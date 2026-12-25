package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	. "fd.io/hs-test/infra"
	"github.com/edwarnicke/exechelper"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2/hpack"
)

func init() {
	RegisterH3Tests(Http3GetTest, Http3IdleTransportCloseTest, Http3PeerConnectionCloseTest, Http3AltSvcCompoundListenerTest, Http3DownloadTest, Http3PostTest, Http3UploadTest, Http3ClientGetRepeatTest,
		Http3MethodsClientTest, Http3ClientHostHeaderTest, Http3HeadResponseCloseTest,
		Http3HeadClientReuseTest, Http3InterimResponsesTest, Http3HeadContentLengthTest,
		Http3ExpectContinueClientTest, Http3ExpectContinueServerTest, Http3ExpectContinueServerLifecycleTest,
		Http3ClientQueuedRequestFlushTest,
		Http3ExpectContinueStreamingRejectionTest, Http3ExpectContinueFixedRejectionTest,
		Http3ExpectContinueClientDisconnectTest,
		Http3ClientGetMultiplexingTest, Http3PeerResetStream, Http3ClientRequestIncompleteTest,
		Http3RequestFinCompleteTest, Http3RequestFinErrorsTest,
		Http3ServerHeadersPrefixTest, Http3ClientHeadersPrefixTest, Http3ClientDataBeforeHeadersTest,
		Http3ClientStreamingBodyTest, Http3ClientStreamingAbortTest, Http3ClientStreamingChildAbortTest, Http3ClientStreamingBodylessTest,
		Http3ServerStreamingBodyTest, Http3ServerStreamingMultiplexingTest,
		Http3ServerStreamingFramingTest, Http3ServerStreamingRejectedTest,
		Http3ClientStreamingTxTest, Http3ClientStreamingTxCloseTest, Http3ClientPutStreamingTest, Http3ClientPutRedirectTest,
		Http3ClientStreamingTxReplyTest, Http3ServerStreamingTxTest,
		Http3ServerStreamingTxResetTest, Http3StreamingTxExchangeTest,
		Http3MissingPseudoHeaderTest, Http3MissingSchemePseudoHeaderTest, Http3MissingPathPseudoHeaderTest,
		Http3MissingAuthorityPseudoHeaderTest, Http3ConnectWithSchemePathPseudoHeadersTest,
		Http3PseudoHeaderAfterRegularTest, Http3ReservedFrameTest, Http3DataFrameOnCtrlStreamTest,
		Http3GoawayOnReqStreamTest, Http3UnknownFrameOnReqStreamTest, Http3GoawayInvalidLengthTest, Http3GoawayEmptyTest,
		Http3GoawayTruncatedIdTest, Http3GoawayExtraBytesTest, Http3GoawayIdTest, Http3ClientGoawayIdTest, Http3SecondSettingsFrameTest,
		Http3PushControlFrameErrorsTest, Http3MaxPushIdTest, Http3ClientPushControlFramesTest,
		Http3ReservedSettingsTest, Http3MissingSettingsTest, Http3SecondCtrlStreamTest,
		Http3SecondQpackDecoderStreamTest, Http3SecondQpackEncoderStreamTest, Http3CtrlStreamClosedTest,
		Http3FragmentedStreamTypeTest, Http3IncompleteStreamTypeCloseTest, Http3CriticalStreamFinTest,
		Http3QpackDecompressionFailedTest, Http3ClientOpenPushStreamTest, Http3RejectClientPushPromiseTest, Http3DataBeforeHeadersTest,
		Http3LongerDataThanContentLengthTest, Http3HalfClosedBeforeAllDataTest, Http3StaticGetTest,
		Http3MaxHeaderListSizeTest, Http3ServerHeadersFrameTooLargeTest, Http3ClientHeadersFrameTooLargeTest,
		Http3Early431UploadTest, Http3Early431DecodedUploadTest, Http3Early501UploadTest,
		Http3Early501CompletedRequestTest, Http3EarlyApplicationUploadTest,
		Http3UnsupportedMethodTest, Http3MalformedMethodTest, Http3SupportedMethodsTest,
		Http3EmptyAuthorityTest,
		Http3PseudoHeadersTest, Http3ResponsePseudoHeadersTest,
		Http3EarlyUnsupportedMethodUploadTest, Http3EarlyUnsupportedMethodCompletedTest,
		Http3EarlyUnsupportedSchemeUploadTest, Http3EarlyUnsupportedSchemeCompletedTest,
		Http3ClientOversizedBodyTest,
		Http3ServerMemLeakTest, Http3ClientMemLeakTest,
		Http3ClientTrailersTest, Http3ServerTrailersTest, Http3TrailerErrorsTest,
		Http3StreamingInteropTest, Http3ServerStreamingInteropTest, Http3ClientTrailerAbortTest)
	RegisterH3MWTests(Http3ClientFailedConnectMWTest, Http3TsFifoMemPressureMWTest,
		Http3StreamingInteropMWTest, Http3StreamingExchangeMWTest, Http3StreamingMultiplexingMWTest)
	RegisterVethsSuite("VethsSuiteHttp3", Http3CliTest, Http3ClientPostTest, Http3ClientPostPtrTest)
}

func http3ServerSessionCleanupCheck(vpp *VppInstance) func() {
	sessions := func() string { return vpp.Vppctl("show session") }
	listenerSessions := sessions()
	return func() {
		EventuallyWithOffset(1, sessions, defaultHttpTimeout, 100*time.Millisecond).
			Should(Equal(listenerSessions), "every VPP thread must return to its listener session count")
	}
}

// A raw QUIC peer controls DATA framing and FIN independently of Content-Length.
func http3StreamingRxServer(s *Http3Suite, waitForClose bool, respond func(*quic.Conn, *quic.Stream) error) (*quic.Listener, string, <-chan error, func()) {
	return http3RxServer(s, waitForClose, nil, func(conn *quic.Conn, stream *quic.Stream) error {
		// Receiving request FIN exercises response RX after the client shut TX.
		if _, err := io.Copy(io.Discard, stream); err != nil {
			return err
		}
		return respond(conn, stream)
	})
}

func http3RxServer(s *Http3Suite, waitForClose bool, config *quic.Config, respond func(*quic.Conn, *quic.Stream) error) (*quic.Listener, string, <-chan error, func()) {
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	listener, err := quic.ListenAddr(net.JoinHostPort(s.HostAddr(), "0"),
		&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, config)
	AssertNil(err)
	done := make(chan error, 1)
	clientFinished := make(chan struct{})
	finish := sync.OnceFunc(func() { close(clientFinished) })
	go func() {
		defer GinkgoRecover()
		run := func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			conn, err := listener.Accept(ctx)
			if err != nil {
				return err
			}
			defer conn.CloseWithError(0, "")
			control, err := conn.OpenUniStream()
			if err != nil {
				return err
			}
			if _, err = control.Write([]byte{0, 4, 0}); err != nil {
				return err
			}
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				return err
			}
			deadline, _ := ctx.Deadline()
			stream.SetDeadline(deadline)
			if err = respond(conn, stream); err != nil {
				return err
			}
			var clientDone <-chan struct{}
			if !waitForClose {
				// Keep reset streams alive until the CLI observes their failure.
				clientDone = clientFinished
			}
			select {
			case <-conn.Context().Done():
				return nil
			case <-clientDone:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		done <- run()
	}()
	return listener, listener.Addr().String(), done, finish
}

func http3ReadExpectFrame(reader *bufio.Reader, wantType uint64) ([]byte, error) {
	return http3ReadExpectFrameWithStart(reader, wantType, nil)
}

func http3ReadExpectFrameWithStart(reader *bufio.Reader, wantType uint64, onFirstData func() error) (_ []byte, err error) {
	if _, err := reader.Peek(1); err != nil {
		return nil, err
	}
	// EOF after the first byte of a frame means the frame was truncated.
	defer func() {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
	}()

	frameType, err := quicvarint.Read(reader)
	if err != nil {
		return nil, err
	}
	if frameType != wantType {
		return nil, fmt.Errorf("expected frame type %d, got %d", wantType, frameType)
	}
	length, err := quicvarint.Read(reader)
	if err != nil {
		return nil, err
	}
	if length > 4<<20 {
		return nil, fmt.Errorf("unexpected frame length %d", length)
	}
	payload := make([]byte, int(length))
	remaining := payload
	if onFirstData != nil && len(payload) > 0 {
		if _, err = io.ReadFull(reader, payload[:1]); err != nil {
			return payload, err
		}
		if err = onFirstData(); err != nil {
			return payload, err
		}
		remaining = payload[1:]
	}
	_, err = io.ReadFull(reader, remaining)
	return payload, err
}

func TestHttp3ReadExpectFrameEOF(t *testing.T) {
	for _, tc := range []struct {
		name      string
		frameType uint64
		payload   []byte
	}{
		{name: "empty DATA"},
		{name: "DATA", payload: []byte("body")},
		{name: "multi-byte header", frameType: 64, payload: bytes.Repeat([]byte{'x'}, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := http3FinFrame(tc.frameType, tc.payload)
			for end := range len(frame) {
				want := io.ErrUnexpectedEOF
				if end == 0 {
					want = io.EOF
				}
				reader := bufio.NewReader(iotest.OneByteReader(bytes.NewReader(frame[:end])))
				if _, err := http3ReadExpectFrame(reader, tc.frameType); err != want {
					t.Errorf("frame prefix length %d: got %v, want %v", end, err, want)
				}
			}
			reader := bufio.NewReader(iotest.OneByteReader(bytes.NewReader(frame)))
			payload, err := http3ReadExpectFrame(reader, tc.frameType)
			if err != nil || !bytes.Equal(payload, tc.payload) {
				t.Fatalf("complete frame: got payload %q and error %v", payload, err)
			}
			if _, err := http3ReadExpectFrame(reader, tc.frameType); err != io.EOF {
				t.Errorf("after complete frame: got %v, want EOF", err)
			}
		})
	}
}

func http3ReadExpectRequestHeaders(reader *bufio.Reader) (expect string, hasContentLength bool, err error) {
	headers, err := http3ReadExpectFrame(reader, 1)
	if err != nil {
		return "", false, err
	}
	decode := qpack.NewDecoder().Decode(headers)
	for {
		field, err := decode()
		if err == io.EOF {
			return expect, hasContentLength, nil
		}
		if err != nil {
			return "", false, err
		}
		switch field.Name {
		case "expect":
			expect = field.Value
		case "content-length":
			hasContentLength = true
		}
	}
}

func Http3ExpectContinueClientTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	var failures []string
	for _, tc := range httpExpectClientCases() {
		listener, address, done, finish := http3RxServer(s, false, nil, func(_ *quic.Conn, stream *quic.Stream) error {
			reader := bufio.NewReader(stream)
			expect, _, err := http3ReadExpectRequestHeaders(reader)
			if err != nil {
				return err
			}
			if tc.action != "empty" && !strings.EqualFold(expect, "100-continue") {
				return fmt.Errorf("missing 100-continue expectation in request")
			}
			quiet := func() error { return httpExpectNoBytes(reader, stream.SetReadDeadline) }
			final := func(status, body string) error {
				wire, err := http3ResponseTestHeaders(status, [][2]string{{"content-length", strconv.Itoa(len(body))}})
				if err != nil {
					return err
				}
				if _, err := stream.Write(append(wire, http3FinFrame(0, []byte(body))...)); err != nil {
					return err
				}
				return stream.Close()
			}
			peer := httpExpectClientPeer{
				quiet:           quiet,
				setReadDeadline: stream.SetReadDeadline,
				interim: func(status string, fragmented bool) error {
					wire, err := http3ResponseTestHeaders(status, nil)
					if err != nil {
						return err
					}
					if fragmented {
						if _, err := stream.Write(wire[:len(wire)-1]); err != nil {
							return err
						}
						if err := quiet(); err != nil {
							return fmt.Errorf("before the last byte of interim HEADERS: %w", err)
						}
						wire = wire[len(wire)-1:]
					}
					_, err = stream.Write(wire)
					return err
				},
				upload: func(onFirstData func() error) (string, error) {
					var body strings.Builder
					for {
						data, err := http3ReadExpectFrameWithStart(reader, 0, onFirstData)
						if err == io.EOF {
							return body.String(), nil
						}
						if err != nil {
							return "", err
						}
						if len(data) > 0 {
							onFirstData = nil
						}
						body.Write(data)
					}
				},
				final: final,
				abort: func(reset bool) error {
					if reset {
						stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
						return nil
					}
					return stream.Close()
				},
				reject: func() error {
					headers, err := http3ResponseTestHeaders(tc.rejectStatus(), nil)
					if err != nil {
						return err
					}
					if _, err := stream.Write(headers); err != nil {
						return err
					}
					streaming := strings.Contains(tc.options, "stream")
					if streaming {
						if b, err := reader.ReadByte(); err != io.EOF {
							return fmt.Errorf("expected request FIN without a body after final headers, got byte %d, error %v", b, err)
						}
					} else if err := quiet(); err != nil {
						return fmt.Errorf("fixed-length request ended before the final response completed: %w", err)
					}
					// The response has no Content-Length, so FIN completes it.
					if _, err := stream.Write(http3FinFrame(0, []byte(httpExpectReply))); err != nil {
						return err
					}
					if err := stream.Close(); err != nil {
						return err
					}
					if streaming {
						return nil
					}
					_, err = reader.ReadByte()
					reset, ok := err.(*quic.StreamError)
					if !ok || !reset.Remote || reset.StreamID != stream.StreamID() ||
						reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeRequestCanceled) {
						return fmt.Errorf("expected request RESET_STREAM(H3_REQUEST_CANCELLED) after the response, got %v", err)
					}
					return nil
				},
			}
			return peer.exchange(tc)
		})
		output := httpExpectRunClient(vpp, tc, "http3", "https://"+address+"/echo")
		finish()
		listener.Close()
		if err := <-done; err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tc.name, err))
		} else if err := tc.outputError(output); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tc.name, err))
		}
	}
	AssertEmpty(failures)
}

func Http3ClientQueuedRequestFlushTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	const reply = "follow-up-complete"
	const file = "/tmp/http3-queued-request.txt"
	body := strings.Repeat("pointer-upload!", 1<<16)
	AssertNil(vpp.Container.CreateFile(file, body))
	config := &quic.Config{InitialStreamReceiveWindow: 8 << 10, MaxStreamReceiveWindow: 8 << 10}
	listener, address, done, finish := http3RxServer(s, false, config, func(conn *quic.Conn, stream *quic.Stream) error {
		readHeaders := func(reader *bufio.Reader) error {
			expect, fixed, err := http3ReadExpectRequestHeaders(reader)
			if err != nil {
				return err
			}
			if expect != "100-continue" || !fixed {
				return fmt.Errorf("expected a fixed-length request with Expect: 100-continue")
			}
			return nil
		}
		readUpload := func(reader *bufio.Reader) error {
			remaining := body
			for {
				upload, err := http3ReadExpectFrame(reader, 0)
				if err == io.EOF && remaining == "" {
					return nil
				}
				if err != nil || !strings.HasPrefix(remaining, string(upload)) {
					return fmt.Errorf("received %d of %d upload bytes before error: %v",
						len(body)-len(remaining), len(body), err)
				}
				remaining = remaining[len(upload):]
			}
		}
		respond := func(request *quic.Stream, payload string) error {
			headers, err := http3ResponseTestHeaders("200", [][2]string{{"content-length", strconv.Itoa(len(payload))}})
			if err != nil {
				return err
			}
			_, err = request.Write(append(headers, http3FinFrame(0, []byte(payload))...))
			return err
		}
		first := bufio.NewReader(stream)
		if err := readHeaders(first); err != nil {
			return err
		}
		if err := http3WaitClientSession(conn.Context(), vpp, "tx-body-started", "Tx fifo: cursize 8 "); err != nil {
			return fmt.Errorf("waiting for the first upload to start while QUIC credit is limited: %w", err)
		}
		if err := respond(stream, "first-response"); err != nil {
			return err
		}
		if err := httpWaitClientSession(context.Background(), vpp, 3, func(output string) bool {
			return strings.Contains(output, "req state: wait app method") &&
				strings.Contains(output, "descheduled") && httpClientFollowUpQueued(output)
		}); err != nil {
			return fmt.Errorf("waiting for the follow-up FLUSH before returning QUIC credit: %w", err)
		}
		if err := readUpload(first); err != nil {
			return fmt.Errorf("finishing the first upload: %w", err)
		}
		if err := stream.Close(); err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(conn.Context(), 2*time.Second)
		defer cancel()
		next, err := conn.AcceptStream(ctx)
		if err != nil {
			return fmt.Errorf("waiting for the follow-up on the same QUIC connection: %w", err)
		}
		if next.StreamID() != stream.StreamID()+4 {
			return fmt.Errorf("unexpected follow-up stream ID %d", next.StreamID())
		}
		deadline, _ := ctx.Deadline()
		if err := next.SetDeadline(deadline); err != nil {
			return err
		}
		second := bufio.NewReader(next)
		if err := readHeaders(second); err != nil {
			return fmt.Errorf("reading follow-up HEADERS: %w", err)
		}
		if err := readUpload(second); err != nil {
			return fmt.Errorf("reading follow-up DATA after the single FLUSH: %w", err)
		}
		if err := respond(next, reply); err != nil {
			return err
		}
		return next.Close()
	})
	defer listener.Close()
	defer finish()
	output := vpp.Vppctl("http cli client http3 use-ptr method post repeat 2 file %s header Expect:100-continue flush-on-queue uri https://%s/echo",
		file, address)
	finish()
	AssertNil(<-done, output)
	AssertEqual(reply, strings.TrimSpace(output))
}

func http3WaitClientSession(ctx context.Context, vpp *VppInstance, fields ...string) error {
	err := httpWaitClientSession(ctx, vpp, 2, func(sessions string) bool {
		for _, field := range fields {
			if !strings.Contains(sessions, field) {
				return false
			}
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("waiting for HTTP/3 client session with %q: %w", fields, err)
	}
	return nil
}

func Http3ExpectContinueStreamingRejectionTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("streaming-upload", 1<<16)
	const file = "/tmp/h3-stream-tx.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	config := &quic.Config{InitialStreamReceiveWindow: 8 << 10, MaxStreamReceiveWindow: 8 << 10}
	for _, tc := range []struct {
		status      string
		knownLength bool
	}{
		{status: "413", knownLength: true},
		{status: "413"},
		{status: "503", knownLength: true},
		{status: "200", knownLength: true},
	} {
		for _, expectContinue := range []bool{true, false} {
			By(fmt.Sprintf("early %s after request DATA, Expect %t, known response length %t", tc.status, expectContinue, tc.knownLength))
			reply := "request-rejected"
			success := tc.status == "200"
			if success {
				reply = "request-complete"
			}
			listener, address, done, finish := http3RxServer(s, false, config, func(conn *quic.Conn, stream *quic.Stream) error {
				reader := bufio.NewReader(stream)
				expect, hasContentLength, err := http3ReadExpectRequestHeaders(reader)
				if err != nil {
					return err
				}
				if hasContentLength {
					return fmt.Errorf("streaming request unexpectedly declares Content-Length")
				}
				if strings.EqualFold(expect, "100-continue") != expectContinue {
					return fmt.Errorf("unexpected Expect field %q", expect)
				}
				if expectContinue {
					if err := httpExpectNoBytes(reader, stream.SetReadDeadline); err != nil {
						return err
					}
					interim, err := http3ResponseTestHeaders("100", nil)
					if err != nil {
						return err
					}
					if _, err := stream.Write(interim); err != nil {
						return err
					}
				}
				upload, err := http3ReadExpectFrame(reader, 0)
				if err != nil || len(upload) == 0 {
					return fmt.Errorf("expected nonempty request DATA before the final response, got %d bytes and %v", len(upload), err)
				}
				// Withhold further QUIC receive credit until VPP processes the final headers.
				if err := http3WaitClientSession(conn.Context(), vpp, "req state: app io more streaming data",
					"Tx fifo: cursize 4096 nitems 4096"); err != nil {
					return fmt.Errorf("stalling the producer after its first DATA frame: %w", err)
				}
				var fields [][2]string
				if tc.knownLength {
					fields = append(fields, [2]string{"content-length", strconv.Itoa(len(reply))})
				}
				final, err := http3ResponseTestHeaders(tc.status, fields)
				if err != nil {
					return err
				}
				if _, err := stream.Write(final); err != nil {
					return err
				}
				processed := []string{"tx-cancelled"}
				if success {
					processed = []string{"req state: transport io more data", "Rx fifo: cursize 0 nitems 4096"}
				}
				if err := http3WaitClientSession(conn.Context(), vpp, processed...); err != nil {
					return fmt.Errorf("processing the %s before returning QUIC credit: %w", tc.status, err)
				}
				for {
					data, err := http3ReadExpectFrame(reader, 0)
					if err == io.EOF {
						break
					}
					if err != nil {
						return fmt.Errorf("waiting for request FIN after %s: %w", tc.status, err)
					}
					upload = append(upload, data...)
				}
				if len(upload) > len(body) || !bytes.Equal(upload, []byte(body[:len(upload)])) {
					return fmt.Errorf("unexpected request body bytes after early %s", tc.status)
				}
				if success {
					if len(upload) != len(body) {
						return fmt.Errorf("early 200 interrupted the upload at %d of %d bytes", len(upload), len(body))
					}
				} else if len(upload) == len(body) {
					return fmt.Errorf("the rejected upload completed before cancellation was observed")
				}
				// Complete the response only after observing a clean request FIN.
				if _, err := stream.Write(http3FinFrame(0, []byte(reply))); err != nil {
					return err
				}
				return stream.Close()
			})
			options := ""
			if expectContinue {
				options = "header Expect:100-continue"
			}
			output := vpp.Vppctl("http cli client http3 stream method post fifo-size 4 file %s %s uri https://%s/echo", file, options, address)
			finish()
			listener.Close()
			AssertNil(<-done)
			AssertContains(output, reply)
		}
	}
}

func Http3ExpectContinueFixedRejectionTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	const file = "/tmp/h3-fixed-rejection.txt"
	body := strings.Repeat("fixed-upload", 1<<17)
	reply := strings.Repeat("request-rejected", 4096)
	AssertNil(vpp.Container.CreateFile(file, body))
	var cases, uploadBytes int
	for _, options := range []string{"", "use-ptr"} {
		for _, started := range []bool{false, true} {
			for _, knownLength := range []bool{false, true} {
				By(fmt.Sprintf("fixed upload %q, DATA started %t, known response length %t", options, started, knownLength))
				config := &quic.Config{InitialStreamReceiveWindow: 8 << 10, MaxStreamReceiveWindow: 8 << 10}
				listener, address, done, finish := http3RxServer(s, false, config, func(conn *quic.Conn, stream *quic.Stream) error {
					reader := bufio.NewReader(stream)
					expect, hasContentLength, err := http3ReadExpectRequestHeaders(reader)
					if err != nil {
						return err
					}
					if !hasContentLength || expect != "100-continue" {
						return fmt.Errorf("expected a fixed-length request with Expect:100-continue")
					}
					if started {
						interim, err := http3ResponseTestHeaders("100", nil)
						if err != nil {
							return err
						}
						if _, err := stream.Write(interim); err != nil {
							return err
						}
						first, err := http3ReadExpectFrame(reader, 0)
						if err != nil || len(first) == 0 {
							return fmt.Errorf("expected request DATA before rejection, got %d bytes and %v", len(first), err)
						}
					}
					var fields [][2]string
					if knownLength {
						fields = append(fields, [2]string{"content-length", strconv.Itoa(len(reply))})
					}
					headers, err := http3ResponseTestHeaders("413", fields)
					if err != nil {
						return err
					}
					if _, err := stream.Write(append(headers, http3FinFrame(0, []byte(reply[:1]))...)); err != nil {
						return err
					}
					if err := http3WaitClientSession(conn.Context(), vpp, "tx-abort-pending"); err != nil {
						return err
					}
					readRequest := func() error {
						if started {
							_, err := io.Copy(io.Discard, reader)
							if err == nil {
								return io.EOF
							}
							return err
						}
						if _, err := reader.ReadByte(); err != nil {
							return err
						}
						return fmt.Errorf("received request DATA without sending 100 Continue")
					}
					if err := stream.SetReadDeadline(time.Now().Add(httpExpectQuiet)); err != nil {
						return err
					}
					err = readRequest()
					if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
						return fmt.Errorf("waiting for the rejection response to finish: %w", err)
					}
					if _, err := stream.Write(http3FinFrame(0, []byte(reply[1:]))); err != nil {
						return err
					}
					if err := stream.Close(); err != nil {
						return err
					}
					if err := stream.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
						return err
					}
					err = readRequest()
					reset, ok := err.(*quic.StreamError)
					if !ok || !reset.Remote || reset.StreamID != stream.StreamID() ||
						reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeRequestCanceled) {
						return fmt.Errorf("expected remote RESET_STREAM(H3_REQUEST_CANCELLED) on stream %d after response FIN: %w",
							stream.StreamID(), err)
					}
					if knownLength && options == "use-ptr" {
						return conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
					}
					return nil
				})
				closeOption := ""
				if knownLength {
					// Keep CLI teardown from overtaking the request reset.
					closeOption = "wait-for-peer-close"
				}
				output := vpp.Vppctl("http cli client http3 method post fifo-size 4 file %s %s %s header Expect:100-continue uri https://%s/echo",
					file, options, closeOption, address)
				finish()
				peerErr := <-done
				listener.Close()
				AssertNil(peerErr)
				AssertEqual(reply, strings.TrimSpace(output))
				cases++
				stats := vpp.Vppctl("show http stats version 3")
				totalBytes := HttpStatTotal(stats, "request body bytes sent")
				if started {
					AssertEqual(true, totalBytes > uploadBytes && totalBytes-uploadBytes < len(body), stats)
				} else {
					AssertEqual(uploadBytes, totalBytes, stats)
				}
				uploadBytes = totalBytes
				AssertEqual(cases, HttpStatTotal(stats, "aborted request bodies sent"), stats)
				AssertEqual(0, HttpStatTotal(stats, "completed request bodies sent"), stats)
				AssertEqual(cases*len(reply), HttpStatTotal(stats, "response body bytes received"), stats)
				AssertEqual(cases, HttpStatTotal(stats, "completed response bodies received"), stats)
				AssertEqual(0, HttpStatTotal(stats, "aborted response bodies received"), stats)
			}
		}
	}
}

func Http3ExpectContinueClientDisconnectTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	const file = "/tmp/h3-pointer-upload.txt"
	const reply = "request-complete"
	AssertNil(vpp.Container.CreateFile(file, strings.Repeat("pointer-upload!", 1<<16)))
	config := &quic.Config{InitialStreamReceiveWindow: 8 << 10, MaxStreamReceiveWindow: 8 << 10}
	listener, address, done, _ := http3RxServer(s, true, config, func(conn *quic.Conn, stream *quic.Stream) error {
		expect, fixed, err := http3ReadExpectRequestHeaders(bufio.NewReader(stream))
		if err != nil {
			return err
		}
		if expect != "100-continue" || !fixed {
			return fmt.Errorf("expected a fixed-length request with Expect: 100-continue")
		}
		interim, err := http3ResponseTestHeaders("100", nil)
		if err != nil {
			return err
		}
		if _, err := stream.Write(interim); err != nil {
			return err
		}
		if err := http3WaitClientSession(conn.Context(), vpp, "tx-body-started", "Tx fifo: cursize 8 ",
			"descheduled"); err != nil {
			return fmt.Errorf("waiting for the started pointer upload to block: %w", err)
		}
		final, err := http3ResponseTestHeaders("200", [][2]string{{"content-length", strconv.Itoa(len(reply))}})
		if err != nil {
			return err
		}
		if _, err := stream.Write(append(final, http3FinFrame(0, []byte(reply))...)); err != nil {
			return err
		}
		if err := stream.Close(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(conn.Context(), 2*time.Second)
		defer cancel()
		<-ctx.Done()
		cause := context.Cause(ctx)
		closed, ok := cause.(*quic.ApplicationError)
		if !ok || !closed.Remote || closed.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) {
			return fmt.Errorf("expected a remote H3_NO_ERROR close with the upload still blocked: %w", cause)
		}
		return nil
	})
	defer listener.Close()
	output := vpp.Vppctl("http cli client http3 use-ptr method post file %s header Expect:100-continue uri https://%s/echo",
		file, address)
	AssertNil(<-done, output)
	AssertEqual(reply, strings.TrimSpace(output))
}

func http3StreamingRxRead(stream *quic.Stream) ([]byte, string) {
	reader := quicvarint.NewReader(stream)
	var body []byte
	status := ""
	for {
		frame, err := quicvarint.Read(reader)
		if err == io.EOF {
			return body, status
		}
		AssertNil(err)
		length, err := quicvarint.Read(reader)
		AssertNil(err)
		AssertEqual(true, length < 4<<20)
		payload := make([]byte, int(length))
		_, err = io.ReadFull(reader, payload)
		AssertNil(err)
		switch frame {
		case 0:
			body = append(body, payload...)
		case 1:
			decode := qpack.NewDecoder().Decode(payload)
			for {
				field, err := decode()
				if err == io.EOF {
					break
				}
				AssertNil(err)
				if field.Name == ":status" {
					status = field.Value
				}
			}
		}
	}
}

func Http3ClientStreamingBodyTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	for _, tc := range []struct {
		body          string
		fragmented    bool
		delayedFin    bool
		informational bool
		generic       bool
	}{
		{body: ""},
		{body: "", delayedFin: true},
		{body: "small-stream"},
		{body: "fragmented-stream", fragmented: true, delayedFin: true},
		{body: strings.Repeat("large-stream!", 90000), delayedFin: true, generic: true},
		{body: strings.Repeat("informational!", 10000), informational: true},
	} {
		for _, client := range []string{"http cli client", "http client"} {
			if client == "http client" && !tc.generic {
				continue
			}
			By(fmt.Sprintf("%s: %d body bytes, fragmented=%t, delayed FIN=%t", client, len(tc.body), tc.fragmented, tc.delayedFin))
			listener, address, done, _ := http3StreamingRxServer(s, true, func(conn *quic.Conn, stream *quic.Stream) error {
				if tc.informational {
					if _, err := stream.Write(http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: "100"}})); err != nil {
						return err
					}
				}
				headers := http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "text/plain"}})
				if tc.fragmented {
					for _, b := range headers {
						if _, err := stream.Write([]byte{b}); err != nil {
							return err
						}
						time.Sleep(time.Millisecond)
					}
				} else if _, err := stream.Write(headers); err != nil {
					return err
				}
				// Empty and unknown frames do not end a body.
				frames := append(http3FinFrame(0, nil), http3FinFrame(0x21, []byte("ignored"))...)
				frames = append(frames, http3FinFrame(0, []byte(tc.body))...)
				if _, err := stream.Write(frames); err != nil {
					return err
				}
				if tc.delayedFin {
					time.Sleep(50 * time.Millisecond)
				}
				return stream.Close()
			})
			started := time.Now()
			var output string
			if client == "http cli client" {
				output = vpp.Vppctl("http cli client http3 fifo-size 4 uri https://" + address + "/")
				AssertEqual(tc.body, strings.TrimSpace(output))
			} else {
				AssertNil(vpp.Container.CreateFile("/tmp/h3-stream-rx.txt", ""))
				output = vpp.Vppctl("http client http3 timeout 5 fifo-size 4k verbose save-to h3-stream-rx.txt uri https://" + address + "/")
				AssertContains(output, fmt.Sprintf("%d bytes saved to file", len(tc.body)))
				if len(tc.body) > 0 {
					checksum, err := vpp.Container.Exec(false, "sha256sum /tmp/h3-stream-rx.txt")
					AssertNil(err)
					AssertContains(checksum, fmt.Sprintf("%x", sha256.Sum256([]byte(tc.body))))
				}
			}
			AssertNil(<-done)
			listener.Close()
			if tc.delayedFin {
				AssertEqual(true, time.Since(started) >= 50*time.Millisecond)
			}
		}
	}
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats"), "connections protocol error"))
}

func Http3ClientTrailersTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	for _, client := range []string{"http cli client", "http client"} {
		for _, body := range []string{"", "trailer-body", strings.Repeat("trailer-body!", 12000)} {
			if client == "http client" && body != "trailer-body" {
				continue
			}
			listener, address, done, _ := http3StreamingRxServer(s, true, func(conn *quic.Conn, stream *quic.Stream) error {
				fields := []qpack.HeaderField{{Name: ":status", Value: "200"}}
				if body != "" {
					fields = append(fields, qpack.HeaderField{Name: "content-type", Value: "text/plain"})
				}
				if _, err := stream.Write(http3EarlyHeaders(fields)); err != nil {
					return err
				}
				if _, err := stream.Write(http3FinFrame(0, []byte(body))); err != nil {
					return err
				}
				trailer := http3EarlyHeaders([]qpack.HeaderField{{Name: "x-checksum", Value: "discarded-trailer"}})
				for _, b := range trailer {
					if _, err := stream.Write([]byte{b}); err != nil {
						return err
					}
					time.Sleep(time.Millisecond)
				}
				// Unknown frames are allowed after trailers. Only FIN ends the body.
				if _, err := stream.Write(http3FinFrame(0x21, []byte("ignored"))); err != nil {
					return err
				}
				time.Sleep(50 * time.Millisecond)
				return stream.Close()
			})
			options := " fifo-size 4"
			if client == "http client" {
				options = " fifo-size 4k verbose timeout 5"
			}
			output := vpp.Vppctl(client + " http3" + options + " uri https://" + address + "/")
			if client == "http cli client" {
				AssertEqual(body, strings.TrimSpace(output))
			} else {
				AssertContains(output, "200 OK")
				if body != "" {
					AssertContains(output, body)
				}
			}
			AssertNotContains(output, "discarded-trailer")
			AssertNil(<-done)
			listener.Close()
		}
	}
}

func Http3StreamingInteropTest(s *Http3Suite) {
	http3StreamingInterop(s, "", strings.Repeat("interoperable-stream!", 12000))
}

func http3StreamingInterop(s *Http3Suite, bodies ...string) {
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	for _, body := range bodies {
		func() {
			listener, err := net.ListenPacket("udp", net.JoinHostPort(s.HostAddr(), "0"))
			AssertNil(err)
			defer listener.Close()
			handled := make(chan error, 1)
			server := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
				Handler: httpStreamingInteropHandler(3, body, handled)}
			defer server.Close()
			go server.Serve(listener)
			httpStreamingInteropClients(s.Containers.Vpp.VppInstance, 3, listener.LocalAddr().String(), body, handled)
		}()
	}
}

func Http3ClientTrailerAbortTest(s *Http3Suite) {
	for _, client := range []string{"http cli client", "http client"} {
		for _, reset := range []bool{false, true} {
			if client == "http client" && !reset {
				continue
			}
			listener, address, done, finish := http3StreamingRxServer(s, false, func(conn *quic.Conn, stream *quic.Stream) error {
				frames := http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: "200"}})
				frames = append(frames, http3FinFrame(0, []byte("body-before-trailers"))...)
				frames = append(frames, http3EarlyHeaders([]qpack.HeaderField{{Name: "x-checksum", Value: "valid"}})...)
				if _, err := stream.Write(frames); err != nil {
					return err
				}
				time.Sleep(25 * time.Millisecond)
				if reset {
					stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
					return nil
				}
				return conn.CloseWithError(0, "trailers without FIN")
			})
			options := ""
			if client == "http client" {
				options = " timeout 5"
			}
			output := s.Containers.Vpp.VppInstance.Vppctl(client + " http3" + options + " uri https://" + address + "/")
			finish()
			AssertContains(output, "transport closed")
			AssertNil(<-done)
			listener.Close()
		}
	}
}

func Http3StreamingInteropMWTest(s *Http3Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	http3StreamingInterop(s, strings.Repeat("interoperable-stream!", 12000))
	http3ServerStreamingInterop(s, strings.Repeat("streamed\x00body\r\n", 90000))
}

func Http3ServerStreamingInteropTest(s *Http3Suite) {
	http3ServerStreamingInterop(s)
}

func http3ServerStreamingInterop(s *Http3Suite, bodies ...string) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		QUICConfig: &quic.Config{InitialStreamReceiveWindow: 1024, MaxStreamReceiveWindow: 1024}}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	httpServerStreamingInterop(client, 3, "https://"+address, bodies...)
	AssertEqual(1, HttpStatTotal(s.Containers.Vpp.VppInstance.Vppctl("show http stats"), "connections accepted"))
}

func Http3StreamingExchangeMWTest(s *Http3Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	http3StreamingTxExchange(s, []string{"/echo-stream-drain", "/echo-stream-close"},
		[]string{strings.Repeat("both-directions!", 80000)})
}

func Http3StreamingMultiplexingMWTest(s *Http3Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	Http3ServerStreamingMultiplexingTest(s)
}

func Http3ServerTrailersTest(s *Http3Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	for _, body := range []string{"", "small-body", strings.Repeat("body-before-trailers!", 10000)} {
		for _, empty := range []bool{false, true} {
			stream, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
			_, err = stream.Write(http3FinHeaders("POST", "/echo", ""))
			AssertNil(err)
			_, err = stream.Write(http3FinFrame(0, []byte(body)))
			AssertNil(err)
			trailer := http3FinFrame(1, []byte{0, 0})
			if !empty {
				trailer = http3EarlyHeaders([]qpack.HeaderField{{Name: "x-checksum", Value: "discarded"}})
			}
			_, err = stream.Write(trailer[:len(trailer)-1])
			AssertNil(err)
			time.Sleep(10 * time.Millisecond)
			_, err = stream.Write(trailer[len(trailer)-1:])
			AssertNil(err)
			// A complete trailer must not trigger the server's echo response.
			AssertNil(stream.SetReadDeadline(time.Now().Add(25 * time.Millisecond)))
			n, err := stream.Read(make([]byte, 1))
			AssertEqual(0, n)
			AssertNotNil(err)
			AssertEqual(true, err.(net.Error).Timeout())
			AssertNil(stream.SetReadDeadline(time.Now().Add(5 * time.Second)))
			_, err = stream.Write(http3FinFrame(0x21, []byte("padding")))
			AssertNil(err)
			AssertNil(stream.Close())
			reply, status := http3StreamingRxRead(stream)
			AssertEqual("200", status)
			AssertEqual(body, string(reply))
		}
	}
}

func Http3TrailerErrorsTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	valid := http3EarlyHeaders([]qpack.HeaderField{{Name: "x-checksum", Value: "ok"}})
	for _, tc := range []struct {
		name       string
		trailer    []byte
		length     string
		code       http3.ErrCode
		connection bool
	}{
		{"pseudo-header", http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: "200"}}), "", http3.ErrCodeMessageError, false},
		{"content-length", http3EarlyHeaders([]qpack.HeaderField{{Name: "content-length", Value: "0"}}), "", http3.ErrCodeMessageError, false},
		{"short body", valid, "10", http3.ErrCodeMessageError, false},
		{"missing QPACK prefix", http3FinFrame(1, nil), "", http3.ErrCodeFrameError, true},
		{"short QPACK prefix", http3FinFrame(1, []byte{0}), "", http3.ErrCodeFrameError, true},
		{"compression", http3FinFrame(1, []byte{1, 0}), "", http3.ErrCodeQPACKDecompressionFailed, true},
		{"truncated", valid[:len(valid)-1], "", http3.ErrCodeFrameError, true},
		{"second trailer", append(bytes.Clone(valid), valid...), "", http3.ErrCodeFrameUnexpected, true},
		{"DATA after trailer", append(bytes.Clone(valid), http3FinFrame(0, []byte("extra"))...), "", http3.ErrCodeFrameUnexpected, true},
		{"empty DATA after trailer", append(bytes.Clone(valid), http3FinFrame(0, nil)...), "", http3.ErrCodeFrameUnexpected, true},
	} {
		By(tc.name)
		conn := H3ClientConnect(address)
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
		_, err = stream.Write(http3FinHeaders("POST", "/echo", tc.length))
		AssertNil(err)
		_, err = stream.Write(http3FinFrame(0, []byte("body")))
		AssertNil(err)
		_, err = stream.Write(tc.trailer)
		AssertNil(err)
		http3CloseRequest(stream, tc.code)
		_, err = io.ReadAll(stream)
		if tc.connection {
			AssertMatchError(err, &quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(tc.code), Remote: true})
		} else {
			AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(tc.code), Remote: true})
			healthy, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(healthy.SetDeadline(time.Now().Add(5 * time.Second)))
			_, err = healthy.Write(http3FinHeaders("POST", "/echo", ""))
			AssertNil(err)
			AssertNil(healthy.Close())
			_, status := http3StreamingRxRead(healthy)
			AssertEqual("200", status)
		}
		AssertNil(conn.CloseWithError(0, ""))
	}
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(3, HttpStatTotal(stats, "streams protocol error"), stats)
	AssertEqual(7, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "header limit rejections"), stats)
}

func Http3ClientStreamingAbortTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	for _, mode := range []string{"reset", "connection", "truncated DATA", "partial frame header", "informational FIN"} {
		By(mode)
		listener, address, done, finish := http3StreamingRxServer(s, false, func(conn *quic.Conn, stream *quic.Stream) error {
			status := "200"
			if mode == "informational FIN" {
				status = "100"
			}
			if _, err := stream.Write(http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: status}})); err != nil {
				return err
			}
			if mode == "informational FIN" {
				return stream.Close()
			}
			if _, err := stream.Write(http3FinFrame(0, []byte("partial"))); err != nil {
				return err
			}
			time.Sleep(20 * time.Millisecond)
			switch mode {
			case "reset":
				stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			case "connection":
				return conn.CloseWithError(0, "no response FIN")
			case "truncated DATA":
				if _, err := stream.Write([]byte{0, 8, 'x'}); err != nil {
					return err
				}
				return stream.Close()
			case "partial frame header":
				if _, err := stream.Write([]byte{0x40}); err != nil {
					return err
				}
				return stream.Close()
			}
			return nil
		})
		output := vpp.Vppctl("http cli client http3 fifo-size 4 uri https://" + address + "/")
		finish()
		AssertContains(output, "transport closed")
		AssertNil(<-done)
		listener.Close()
	}
}

func Http3ClientStreamingChildAbortTest(s *Http3Suite) {
	for _, trailers := range []bool{false, true} {
		By(fmt.Sprintf("connection closes without child FIN, trailers=%t", trailers))
		func() {
			listener, address, done, finish := http3StreamingRxServer(s, false, func(conn *quic.Conn, parent *quic.Stream) error {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				child, err := conn.AcceptStream(ctx)
				if err != nil {
					return err
				}
				deadline, _ := ctx.Deadline()
				child.SetDeadline(deadline)
				if parent.StreamID() != 0 || child.StreamID() != 4 {
					return fmt.Errorf("expected parent stream 0 and child stream 4, got %d and %d", parent.StreamID(), child.StreamID())
				}
				if _, err = io.Copy(io.Discard, child); err != nil {
					return err
				}
				// Complete the parent so connection closure cannot mask the child
				// error with an interrupted parent response.
				if _, err = parent.Write(http3EarlyHeaders([]qpack.HeaderField{
					{Name: ":status", Value: "200"}, {Name: "content-length", Value: "0"}})); err != nil {
					return err
				}
				if err = parent.Close(); err != nil {
					return err
				}
				frames := http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: "200"}})
				// Exceed receive buffering so the application must consume the
				// streaming metadata before the connection closes.
				frames = append(frames, http3FinFrame(0, bytes.Repeat([]byte("x"), 2<<20))...)
				if _, err = child.Write(frames); err != nil {
					return err
				}
				if trailers {
					if _, err = child.Write(http3EarlyHeaders([]qpack.HeaderField{{Name: "x-checksum", Value: "valid"}})); err != nil {
						return err
					}
				}
				return conn.CloseWithError(0, "child response has no FIN")
			})
			defer listener.Close()
			output := s.Containers.Vpp.VppInstance.Vppctl(
				"http client http3 streams 2 repeat 2 timeout 5 fifo-size 4k uri https://%s/", address)
			finish()
			AssertNil(<-done)
			AssertContains(output, "transport closed")
			AssertNotContains(output, "2 request(s)")
		}()
	}
}

func Http3ClientStreamingBodylessTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	for _, tc := range []struct{ status, length string }{{"204", ""}, {"304", "999"}, {"200", "0"}, {"200", ""}} {
		listener, address, done, _ := http3StreamingRxServer(s, true, func(conn *quic.Conn, stream *quic.Stream) error {
			fields := []qpack.HeaderField{{Name: ":status", Value: tc.status}, {Name: "content-type", Value: "text/plain"}}
			if tc.length != "" {
				fields = append(fields, qpack.HeaderField{Name: "content-length", Value: tc.length})
			}
			if _, err := stream.Write(http3EarlyHeaders(fields)); err != nil {
				return err
			}
			return stream.Close()
		})
		output := vpp.Vppctl("http client http3 verbose timeout 5 uri https://" + address + "/")
		AssertContains(output, "HTTP/3 "+tc.status)
		AssertNotContains(output, "transport closed")
		AssertNil(<-done)
		listener.Close()
	}
}

func Http3ServerStreamingBodyTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	var requests, payloadBytes int
	for _, method := range []string{"GET", "POST", "PUT"} {
		for _, body := range []string{"", "small-request", strings.Repeat("streamed\x00request\r\n", 70000)} {
			for _, delayed := range []bool{false, true} {
				By(fmt.Sprintf("%s: %d bytes, delayed FIN=%t", method, len(body), delayed))
				stream, err := conn.OpenStream()
				AssertNil(err)
				AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
				_, err = stream.Write(http3FinHeaders(method, "/echo", ""))
				AssertNil(err)
				_, err = stream.Write(http3FinFrame(0, nil))
				AssertNil(err)
				_, err = stream.Write(http3FinFrame(0, []byte(body)))
				AssertNil(err)
				if delayed {
					time.Sleep(20 * time.Millisecond)
				}
				AssertNil(stream.Close())
				data, status := http3StreamingRxRead(stream)
				AssertEqual("200", status)
				AssertEqual(body, string(data))
				requests++
				payloadBytes += len(body)
			}
		}
	}
	// Bare HEADERS followed separately by FIN carry no body, even without Content-Length.
	stream, err := conn.OpenStream()
	AssertNil(err)
	_, err = stream.Write(http3FinHeaders("POST", "/echo", ""))
	AssertNil(err)
	Eventually(func() int {
		return HttpStatTotal(vpp.Vppctl("show http stats version 3"), "requests received")
	}, defaultHttpTimeout, 100*time.Millisecond).Should(Equal(requests + 1))
	AssertNil(stream.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	AssertNil(stream.Close())
	data, status := http3StreamingRxRead(stream)
	AssertEqual("200", status)
	AssertEmpty(data)
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(payloadBytes, HttpStatTotal(stats, "request body bytes received"), stats)
	AssertEqual(requests, HttpStatTotal(stats, "completed request bodies received"), stats)
	AssertEqual(0, HttpStatTotal(stats, "aborted request bodies received"), stats)
	AssertEqual(payloadBytes, HttpStatTotal(stats, "response body bytes sent"), stats)
	AssertNotContains(vpp.Vppctl("show session verbose"), " closed ")
}

func Http3ServerStreamingMultiplexingTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	blocked, err := conn.OpenStream()
	AssertNil(err)
	blocked.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = blocked.Write(append(http3FinHeaders("POST", "/echo", ""), http3FinFrame(0, []byte("partial"))...))
	AssertNil(err)
	for range 3 {
		stream, err := conn.OpenStream()
		AssertNil(err)
		stream.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = stream.Write(append(http3FinHeaders("POST", "/echo", ""), http3FinFrame(0, []byte("healthy"))...))
		AssertNil(err)
		AssertNil(stream.Close())
		body, status := http3StreamingRxRead(stream)
		AssertEqual("200", status)
		AssertEqual("healthy", string(body))
	}
	blocked.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	_, err = blocked.Read([]byte{0})
	AssertNotNil(err)
	AssertNil(context.Cause(conn.Context()), "resetting one request must preserve the connection")
}

func Http3ServerStreamingFramingTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	for _, trailing := range [][]byte{{0, 8, 'x'}, {0x40}, {0x21, 5, 'x'}} {
		conn := H3ClientConnect(address)
		stream, err := conn.OpenStream()
		AssertNil(err)
		stream.SetDeadline(time.Now().Add(5 * time.Second))
		request := append(http3FinHeaders("POST", "/echo", ""), http3FinFrame(0, []byte("prefix"))...)
		request = append(request, trailing...)
		_, err = stream.Write(request)
		AssertNil(err)
		AssertNil(stream.Close())
		_, err = stream.Read([]byte{0})
		AssertMatchError(err, &quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameError), Remote: true})
		conn.CloseWithError(0, "")
	}
}

func Http3ServerStreamingRejectedTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server http3 uri https://" + address + " url-handlers"))
	AssertEmpty(vpp.Vppctl("test-url-handler enable"))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStream()
	AssertNil(err)
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = stream.Write(http3FinHeaders("POST", "/test3", ""))
	AssertNil(err)
	body := http3ReadEarlyResponse(stream, "411")
	AssertEmpty(body)
	// Rejection must preserve the response and leave the connection usable.
	next, err := conn.OpenStream()
	AssertNil(err)
	next.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = next.Write(http3FinHeaders("GET", "/version.json", "0"))
	AssertNil(err)
	http3CloseRequest(next, http3.ErrCodeNoError)
	data, status := http3StreamingRxRead(next)
	AssertEqual("200", status)
	AssertContains(string(data), "build_date")
}

func http3StreamingTxHeaders(stream *quic.Stream) []qpack.HeaderField {
	reader := quicvarint.NewReader(stream)
	frame, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(uint64(1), frame)
	length, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(true, length < 1<<20)
	payload := make([]byte, int(length))
	_, err = io.ReadFull(reader, payload)
	AssertNil(err)
	decode := qpack.NewDecoder().Decode(payload)
	var fields []qpack.HeaderField
	for {
		field, err := decode()
		if err == io.EOF {
			return fields
		}
		AssertNil(err)
		AssertNotEqual("content-length", field.Name)
		AssertNotEqual("transfer-encoding", field.Name)
		fields = append(fields, field)
	}
}

func http3StreamingTxBody(stream *quic.Stream) []byte {
	reader := quicvarint.NewReader(stream)
	var body []byte
	for {
		frame, err := quicvarint.Read(reader)
		if err == io.EOF {
			return body
		}
		AssertNil(err)
		AssertEqual(uint64(0), frame)
		length, err := quicvarint.Read(reader)
		AssertNil(err)
		AssertEqual(true, length < 4<<20)
		payload := make([]byte, int(length))
		_, err = io.ReadFull(reader, payload)
		AssertNil(err)
		body = append(body, payload...)
	}
}

func http3StreamingTxClient(s *Http3Suite, method, body, options, client, reply string) {
	vpp := s.Containers.Vpp.VppInstance
	file := "/tmp/h3-stream-tx.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	uploadRead := make(chan struct{})
	config := &quic.Config{InitialStreamReceiveWindow: 1024, MaxStreamReceiveWindow: 1024}
	uploadBlocked := make(chan struct{})
	if reply == "413" {
		blocked := sync.OnceFunc(func() { close(uploadBlocked) })
		trace := http3TraceFunc(func(event qlogwriter.Event) {
			if p, ok := event.(qlog.PacketReceived); ok {
				for _, frame := range p.Frames {
					if f, ok := frame.Frame.(*qlog.StreamDataBlockedFrame); ok && f.StreamID == 0 {
						blocked()
					}
				}
			}
		})
		config.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	} else if strings.Contains(options, "close-after-tx") {
		var mu sync.Mutex
		finPackets := make(map[qlog.PacketNumber]bool)
		trace := http3TraceFunc(func(event qlogwriter.Event) {
			mu.Lock()
			wait := false
			switch p := event.(type) {
			case qlog.PacketReceived:
				for _, frame := range p.Frames {
					if f, ok := frame.Frame.(*qlog.StreamFrame); ok && f.StreamID == 0 && f.Fin {
						finPackets[p.Header.PacketNumber] = true
					}
				}
			case qlog.PacketSent:
				if p.Header.PacketType == qlog.PacketType1RTT {
					for _, frame := range p.Frames {
						if ack, ok := frame.Frame.(*qlog.AckFrame); ok {
							for pn := range finPackets {
								wait = wait || ack.AcksPacket(pn)
							}
						}
					}
				}
			}
			mu.Unlock()
			if wait {
				// quic-go can discard unread stream data on CONNECTION_CLOSE.
				// Verify the upload before its FIN ACK lets VPP close the connection.
				select {
				case <-uploadRead:
				case <-ctx.Done():
				}
			}
		})
		config.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	}
	listener, err := quic.ListenAddr(net.JoinHostPort(s.HostAddr(), "0"),
		&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}},
		config)
	AssertNil(err)
	defer listener.Close()
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer GinkgoRecover()
		defer close(done)
		conn, err := listener.Accept(ctx)
		AssertNil(err)
		defer conn.CloseWithError(0, "")
		control, err := conn.OpenUniStream()
		AssertNil(err)
		_, err = control.Write([]byte{0, 4, 0})
		AssertNil(err)
		stream, err := conn.AcceptStream(ctx)
		AssertNil(err)
		deadline, _ := ctx.Deadline()
		AssertNil(stream.SetDeadline(deadline))
		fields := http3StreamingTxHeaders(stream)
		AssertContains(fields, qpack.HeaderField{Name: ":method", Value: method})
		AssertContains(fields, qpack.HeaderField{Name: ":path", Value: "/echo"})
		if reply == "413" {
			// Keep the request blocked through the app's disconnect.
			select {
			case <-uploadBlocked:
			case <-ctx.Done():
				Fail("upload did not reach the peer's stream flow-control limit")
			}
		}
		earlySuccess := strings.HasPrefix(reply, "early-200")
		if reply == "100" || reply == "413" || earlySuccess {
			status := strings.TrimSuffix(strings.TrimPrefix(reply, "early-"), "-known")
			fields := []qpack.HeaderField{{Name: ":status", Value: status}}
			if earlySuccess {
				fields = append(fields, qpack.HeaderField{Name: "content-type", Value: "text/plain"})
			}
			if reply == "413" {
				fields = append(fields, qpack.HeaderField{Name: "content-length", Value: "0"})
			} else if reply == "early-200-known" {
				fields = append(fields, qpack.HeaderField{Name: "content-length", Value: "16"})
			}
			_, err = stream.Write(http3EarlyHeaders(fields))
			AssertNil(err)
			if earlySuccess {
				_, err = stream.Write(http3FinFrame(0, []byte("request-")))
				AssertNil(err)
			}
		}
		if reply == "413" {
			AssertNil(stream.Close())
		} else if reply == "reset" {
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		} else {
			// Hold a small receive window closed before draining the upload.
			time.Sleep(20 * time.Millisecond)
			AssertEqual(body, string(http3StreamingTxBody(stream)))
			if strings.Contains(options, "close-after-tx") {
				AssertNil(context.Cause(conn.Context()), "connection closed before request FIN was acknowledged")
				close(uploadRead)
				// Full disconnect must close the connection without a response.
				select {
				case <-conn.Context().Done():
				case <-ctx.Done():
					Fail("full disconnect waited for a response")
				}
				closed, ok := context.Cause(conn.Context()).(*quic.ApplicationError)
				AssertEqual(true, ok, "expected a remote application close")
				AssertEqual(quic.ApplicationErrorCode(0), closed.ErrorCode)
				AssertEqual(true, closed.Remote)
				return
			}
			response := http3FinFrame(0, []byte("complete"))
			if !earlySuccess {
				response = append(http3EarlyHeaders([]qpack.HeaderField{
					{Name: ":status", Value: "200"}, {Name: "content-type", Value: "text/plain"},
				}), http3FinFrame(0, []byte("request-complete"))...)
			}
			_, err = stream.Write(response)
			AssertNil(err)
			AssertNil(stream.Close())
		}
		if reply == "reset" {
			<-release
			return
		}
		select {
		case <-conn.Context().Done():
		case <-ctx.Done():
			Fail(fmt.Sprintf("client did not close the connection after %s", reply))
		}
		if reply == "413" {
			closed, ok := context.Cause(conn.Context()).(*quic.ApplicationError)
			AssertEqual(true, ok, "expected a remote application close")
			AssertEqual(quic.ApplicationErrorCode(http3.ErrCodeNoError), closed.ErrorCode)
			AssertEqual(true, closed.Remote)
		}
	}()
	var output string
	if client == "http client" {
		output = vpp.Vppctl("http client http3 put verbose timeout 6 fifo-size 4k file %s uri https://%s/echo", file, listener.Addr())
	} else {
		if reply == "413" {
			options += " wait-for-peer-close"
		}
		output = vpp.Vppctl("http cli client http3 stream method %s fifo-size 4 file %s %s uri https://%s/echo",
			strings.ToLower(method), file, options, listener.Addr())
	}
	close(release)
	<-done
	switch {
	case reply == "413":
		AssertContains(output, "response code: 413")
	case reply == "reset":
		AssertContains(output, "transport closed")
	case !strings.Contains(options, "close-after-tx"):
		AssertContains(output, "request-complete")
	}
}

func Http3ClientStreamingTxTest(s *Http3Suite) {
	for _, tc := range httpStreamingTxCases(strings.Repeat("streaming-tx!", 100000)) {
		By(fmt.Sprintf("%s: %d bytes, %s", tc.method, len(tc.body), tc.options))
		http3StreamingTxClient(s, tc.method, tc.body, tc.options, "http cli client", "200")
	}
}

func Http3ClientStreamingTxCloseTest(s *Http3Suite) {
	for _, body := range []string{"", strings.Repeat("close-stream!", 10000)} {
		By(fmt.Sprintf("full close after streaming %d body bytes", len(body)))
		http3StreamingTxClient(s, "POST", body, "close-after-tx", "http cli client", "200")
	}
}

func Http3ClientPutStreamingTest(s *Http3Suite) {
	http3StreamingTxClient(s, "PUT", strings.Repeat("generic-client!", 100000), "", "http client", "200")
}

func Http3ClientPutRedirectTest(s *Http3Suite) {
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, reply := range []string{"", "redirecting"} {
			func() {
				listener, err := net.ListenPacket("udp", net.JoinHostPort(s.HostAddr(), "0"))
				AssertNil(err)
				defer listener.Close()
				location := "/destination"
				if reply != "" {
					location = "https://" + listener.LocalAddr().String() + location
				}
				body := strings.Repeat("redirect-put!", 10000)
				handled := make(chan error, 2)
				server := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
					Handler: httpPutRedirectHandler(3, status, body, location, reply, handled)}
				defer server.Close()
				go server.Serve(listener)
				httpPutRedirectClient(s.Containers.Vpp.VppInstance, 3, listener.LocalAddr().String(), body, handled)
			}()
		}
	}
}

func Http3ClientStreamingTxReplyTest(s *Http3Suite) {
	for _, reply := range []string{"100", "early-200", "early-200-known", "413", "reset"} {
		By(reply)
		http3StreamingTxClient(s, "POST", strings.Repeat("early-reply!", 10000),
			"tx-delay 0.001", "http cli client", reply)
	}
	http3StreamingTxClient(s, "PUT", strings.Repeat("early-reply!", 10000),
		"", "http client", "early-200")
}

func http3StreamingTxConnect(address string) *quic.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, address,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{InitialStreamReceiveWindow: 1024, MaxStreamReceiveWindow: 1024})
	AssertNil(err)
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0, 4, 0})
	AssertNil(err)
	return conn
}

func http3ExpectRequest(path, length string, expect []string) []byte {
	fields := []qpack.HeaderField{
		{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "localhost"}, {Name: ":path", Value: path},
	}
	if length != "" {
		fields = append(fields, qpack.HeaderField{Name: "content-length", Value: length})
	}
	for _, value := range expect {
		fields = append(fields, qpack.HeaderField{Name: "expect", Value: value})
	}
	return http3EarlyHeaders(fields)
}

func http3ExpectOpen(conn *quic.Conn) *quic.Stream {
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
	return stream
}

func Http3ExpectContinueServerTest(s *Http3Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server http3-enabled fifo-size 4 uri https://%s", address))
	conn := http3StreamingTxConnect(address)
	defer conn.CloseWithError(0, "")
	for _, tc := range httpExpectServerCases() {
		By(tc.name)
		stream := http3ExpectOpen(conn)
		length := strconv.Itoa(len(tc.body))
		if tc.streamed {
			length = ""
		}
		wire := http3ExpectRequest(tc.path, length, tc.expect)
		if tc.fragmented {
			_, err := stream.Write(wire[:len(wire)-1])
			AssertNil(err)
			AssertNil(httpExpectNoBytes(stream, stream.SetReadDeadline), "no interim response before the HEADERS frame is complete")
			wire = wire[len(wire)-1:]
		}
		_, err := stream.Write(wire)
		AssertNil(err)
		if tc.ignoreExpect {
			AssertNil(httpExpectNoBytes(stream, stream.SetReadDeadline), "quoted text must not trigger 100 Continue")
		} else {
			for _, field := range http3ReadEarlyResponseHeaders(stream, "100") {
				AssertNotEqual("content-length", field.Name)
			}
		}
		other := http3ExpectOpen(conn)
		_, err = other.Write(http3ExpectRequest("/echo", "0", nil))
		AssertNil(err)
		AssertNil(other.Close())
		AssertEmpty(http3ReadEarlyResponse(other, "200"), "another stream must finish while the first awaits its body")
		_, err = stream.Write(http3FinFrame(0, []byte(tc.body)))
		AssertNil(err)
		AssertNil(stream.Close())
		http3ReadEarlyResponseHeaders(stream, "200")
		AssertEqual(tc.body, string(http3StreamingTxBody(stream)))
	}
}

func Http3ExpectContinueServerLifecycleTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://%s", address))
	conn := http3StreamingTxConnect(address)
	defer conn.CloseWithError(0, "")
	expect := []string{"100-continue"}
	By("A known empty request needs only a final response")
	stream := http3ExpectOpen(conn)
	_, err := stream.Write(http3ExpectRequest("/echo", "0", expect))
	AssertNil(err)
	AssertNil(stream.Close())
	AssertEmpty(http3ReadEarlyResponse(stream, "200"))
	By("An early application reply survives cancellation of request RX")
	stream = http3ExpectOpen(conn)
	_, err = stream.Write(http3ExpectRequest("/show/version", "8", expect))
	AssertNil(err)
	http3ReadEarlyResponse(stream, "405")
	ctx, cancel := context.WithTimeout(stream.Context(), defaultHttpTimeout)
	defer cancel()
	<-ctx.Done()
	AssertMatchError(context.Cause(ctx), &quic.StreamError{
		StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError), Remote: true,
	}, "expected STOP_SENDING with H3_NO_ERROR after the 405 response")
	By("The CLI waits for the body of a request with an unknown expectation")
	stream = http3ExpectOpen(conn)
	body := "short"
	_, err = stream.Write(http3ExpectRequest("/echo", strconv.Itoa(len(body)), []string{"x-unsupported"}))
	AssertNil(err)
	sibling := http3ExpectOpen(conn)
	_, err = sibling.Write(http3ExpectRequest("/echo", "0", nil))
	AssertNil(err)
	AssertNil(sibling.Close())
	AssertEmpty(http3ReadEarlyResponse(sibling, "200"), "the sibling stream must finish while the body is outstanding")
	AssertNil(httpExpectNoBytes(stream, stream.SetReadDeadline), "an unknown expectation must not trigger 100 Continue")
	_, err = stream.Write(http3FinFrame(0, []byte(body)))
	AssertNil(err)
	AssertNil(stream.Close())
	http3ReadEarlyResponseHeaders(stream, "200")
	AssertEqual(body, string(http3StreamingTxBody(stream)))
	By("FIN with an outstanding Content-Length cannot finish a request")
	stream = http3ExpectOpen(conn)
	_, err = stream.Write(http3ExpectRequest("/echo", "8", expect))
	AssertNil(err)
	http3ReadEarlyResponseHeaders(stream, "100")
	AssertNil(stream.Close())
	data, err := io.ReadAll(stream)
	AssertEmpty(data)
	AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
	By("A reset on a request stream leaves the connection usable")
	stream = http3ExpectOpen(conn)
	_, err = stream.Write(http3ExpectRequest("/echo", "8", expect))
	AssertNil(err)
	http3ReadEarlyResponseHeaders(stream, "100")
	streamMarker := fmt.Sprintf(" stream-id 0x%x conn ", stream.StreamID())
	quicSessions := func() string { return vpp.Vppctl("show session proto quic verbose 2") }
	AssertContains(quicSessions(), streamMarker, "the request stream must be open before reset")
	stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	Eventually(quicSessions, 3*time.Second, 50*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		ContainSubstring("tx frames:"),
		Not(ContainSubstring(streamMarker)),
	), "VPP must retire the reset request stream before the next request")
	next := http3ExpectOpen(conn)
	_, err = next.Write(http3ExpectRequest("/echo", "0", nil))
	AssertNil(err)
	AssertNil(next.Close())
	AssertEmpty(http3ReadEarlyResponse(next, "200"))
}

func http3StreamingTxRequest(conn *quic.Conn, method, path, body string, unknown bool, diagnose ...func()) *quic.Stream {
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(8 * time.Second)))
	length := strconv.Itoa(len(body))
	if unknown {
		length = ""
	}
	_, err = stream.Write(append(http3FinHeaders(method, path, length), http3FinFrame(0, []byte(body))...))
	if err != nil && len(diagnose) != 0 {
		diagnose[0]()
	}
	AssertNil(err)
	if unknown {
		AssertNil(stream.Close())
	} else {
		http3CloseRequest(stream, http3.ErrCodeNoError)
	}
	return stream
}

func Http3ServerStreamingTxTest(s *Http3Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	conn := http3StreamingTxConnect(address)
	defer conn.CloseWithError(0, "")
	for _, tc := range httpStreamingServerTxCases(strings.Repeat("stream-response!", 80000)) {
		By(fmt.Sprintf("%s %s: %d bytes", tc.method, tc.path, len(tc.body)))
		stream := http3StreamingTxRequest(conn, tc.method, tc.path, tc.body, false, func() {
			Log("upload stalled before peer close: %s", s.Containers.Vpp.VppInstance.Vppctl("show session verbose 2"))
			Log(s.Containers.Vpp.VppInstance.Vppctl("show http stats"))
		})
		fields := http3StreamingTxHeaders(stream)
		AssertContains(fields, qpack.HeaderField{Name: ":status", Value: "200"})
		AssertEqual(tc.body, string(http3StreamingTxBody(stream)))
	}
}

func Http3ServerStreamingTxResetTest(s *Http3Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	conn := http3StreamingTxConnect(address)
	defer conn.CloseWithError(0, "")
	stream := http3StreamingTxRequest(conn, "POST", "/echo-stream", strings.Repeat("blocked-stream!", 100000), false)
	http3StreamingTxHeaders(stream)
	reader := quicvarint.NewReader(stream)
	frame, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(uint64(0), frame)
	length, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(true, length > 0)
	// Wait until the request stream has response bytes queued in its QUIC TX FIFO.
	queuedResponse := fmt.Sprintf(`(?m)^\[\d+:\d+\]\[Q\] stream \d+ stream-id 0x%x conn \d+[^\r\n]*[ \t]+\d+[ \t]+[1-9]\d*[ \t\r]*$`, stream.StreamID())
	Eventually(func() string { return vpp.Vppctl("show session verbose") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(MatchRegexp(queuedResponse), "the response must be flow controlled before cancelling")
	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	// This is the fixture's only connection and only request so far.
	Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(MatchRegexp(`(?m)^ *rx frames: reset-stream 0 stop-sending [1-9]\d* `),
			"VPP must receive STOP_SENDING before checking recovery")
	next := http3StreamingTxRequest(conn, "POST", "/echo-stream-drain", "healthy", false)
	http3StreamingTxHeaders(next)
	AssertEqual("healthy", string(http3StreamingTxBody(next)))
	AssertNil(context.Cause(conn.Context()), "resetting one sender must preserve the connection")
	AssertNil(conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""))
	checkCleanup()
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(0, HttpStatTotal(stats, "reset stream requests sent"), stats)
	AssertEqual(0, HttpStatTotal(stats, "reset stream frames received"), stats)
}

func Http3StreamingTxExchangeTest(s *Http3Suite) {
	http3StreamingTxExchange(s, []string{"/echo-stream", "/echo-stream-drain", "/echo-stream-close"},
		[]string{"", strings.Repeat("both-directions!", 80000)})
}

func http3StreamingTxExchange(s *Http3Suite, paths, bodies []string) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server http3-enabled fifo-size 4 uri https://" + address))
	conn := http3StreamingTxConnect(address)
	defer conn.CloseWithError(0, "")
	for _, path := range paths {
		for _, body := range bodies {
			stream := http3StreamingTxRequest(conn, "POST", path, body, true)
			http3StreamingTxHeaders(stream)
			AssertEqual(body, string(http3StreamingTxBody(stream)))
		}
	}
	AssertNotContains(vpp.Vppctl("show session verbose"), " closed ")
}

func Http3StaticGetTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http static server http3 uri https://" + serverAddress + " url-handlers"))
	Log(vpp.Vppctl("test-url-handler enable"))
	args := fmt.Sprintf("-k --max-time 10 --noproxy '*' --http3-only https://%s/version.json", serverAddress)
	writeOut, log := RunCurlContainer(s.Containers.Curl, args)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(log, "HTTP/3 200")
	AssertContains(writeOut, "build_date")
}

func Http3GetTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http cli server http3-enabled listener add uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	Log(vpp.Vppctl("show session verbose 2"))
	args := fmt.Sprintf("-k --max-time 10 --noproxy '*' --http3-only https://%s/show/version", serverAddress)
	writeOut, log := RunCurlContainer(s.Containers.Curl, args)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(log, "HTTP/3 200")
	AssertContains(writeOut, "<html>", "<html> not found in the result!")
	AssertContains(writeOut, "</html>", "</html> not found in the result!")

	/* test session cleanup */
	checkCleanup()
	o := vpp.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections accepted"))
	AssertEqual(1, HttpStatTotal(o, "application streams opened"))
	AssertEqual(1, HttpStatTotal(o, "application streams closed"))
	AssertEqual(1, HttpStatTotal(o, "requests received"))
	AssertEqual(1, HttpStatTotal(o, "responses sent"))
	ctrlStreamsOpened := HttpStatTotal(o, "control streams opened")
	ctrlStreamsClosed := HttpStatTotal(o, "control streams closed")
	AssertEqual(ctrlStreamsOpened-ctrlStreamsClosed, 0, "control streams not cleaned up")

	/* test server app stop listen */
	Log(vpp.Vppctl("http cli server listener del uri https://" + serverAddress))
	o = vpp.Vppctl("show session verbose")
	AssertNotContains(o, "LISTEN")
}

func Http3AltSvcCompoundListenerTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	uri := "https://" + net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	o := vpp.Vppctl("http cli server http3-enabled listener add uri " + uri)
	Log(o)
	AssertEmpty(strings.TrimSpace(o))

	Log(vpp.Vppctl("show session verbose 2"))

	// The compound listener advertises its own port without an explicit Alt-Svc port.
	for _, protoMajor := range []int{1, 2} {
		client := NewHttpClient(defaultHttpTimeout, protoMajor == 2)
		defer client.CloseIdleConnections()
		resp, err := client.Get(uri + "/show/version")
		AssertNil(err, fmt.Sprint(err))
		defer resp.Body.Close()
		Log(DumpHttpResp(resp, false))

		AssertHttpStatus(resp, http.StatusOK)
		AssertEqual(protoMajor, resp.ProtoMajor)
		AssertHttpHeaderWithValue(resp, "Alt-Svc", fmt.Sprintf(`h3=":%s"`, s.Ports.Port1))
	}

	// Verify that HTTP/3 is reachable on the advertised UDP port.
	args := fmt.Sprintf("-k --max-time 10 --noproxy '*' --http3-only %s/show/version", uri)
	_, log := RunCurlContainer(s.Containers.Curl, args)
	AssertContains(log, "HTTP/3 200")
}

func Http3DownloadTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	uri := fmt.Sprintf("https://%s/test_file_10M", serverAddress)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, "", "200", 30, []string{"--http3-only"})
	}()
	Log(vpp.Vppctl("show session verbose 2"))
	AssertNil(<-finished)
}

func Http3PostTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	args := fmt.Sprintf("-k --max-time 30 --noproxy '*' --http3-only -d XXXXXXXX https://%s/test_file_8", serverAddress)
	_, log := RunCurlContainer(s.Containers.Curl, args)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(log, "HTTP/3 200")
}

func Http3UploadTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	args := fmt.Sprintf("-k --max-time 30 --noproxy '*' --http3-only --data-binary @/tmp/testFile https://%s/test_file_10M",
		serverAddress)
	_, log := RunCurlContainer(s.Containers.Curl, args)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(log, "HTTP/3 200")
}

func Http3IdleTransportCloseTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri https://%s http3 url-handlers keepalive-timeout 2", address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)

	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{}).NewClientConn(conn)
	ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address+"/version.json", nil)
	AssertNil(err)
	resp, err := client.RoundTrip(req)
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	_, err = io.Copy(io.Discard, resp.Body)
	AssertNil(err)
	AssertNil(resp.Body.Close())

	Eventually(conn.Context().Done(), defaultHttpTimeout).Should(BeClosed())
	Expect(context.Cause(conn.Context())).To(BeAssignableToTypeOf(&quic.IdleTimeoutError{}))
	checkCleanup()
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(1, HttpStatTotal(stats, "connections accepted"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections closed"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections transport closed"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections timeout"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections reset by peer"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "critical streams closed unexpectedly"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connection close errors sent"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connection close errors received"), stats)
}

func Http3PeerConnectionCloseTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	for _, code := range []quic.ApplicationErrorCode{
		quic.ApplicationErrorCode(http3.ErrCodeNoError),
		quic.ApplicationErrorCode(http3.ErrCodeFrameError),
		quic.ApplicationErrorCode(1<<40 | uint64(http3.ErrCodeFrameError)),
	} {
		conn := H3ClientConnect(address)
		defer conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		http3StreamTypeCheckRequest(conn)
		AssertNil(conn.CloseWithError(code, ""))
	}
	checkCleanup()
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(3, HttpStatTotal(stats, "connections transport closed"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connection close errors sent"), stats)
	AssertEqual(2, HttpStatTotal(stats, "connection close errors received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "close received FRAME_ERROR"), stats)
	AssertEqual(1, HttpStatTotal(stats, "close received UNKNOWN"), stats)
	AssertNotContains(stats, "close received NO_ERROR")
	AssertNotContains(vpp.Vppctl("show http stats version 2"), "connection close errors received")
	AssertEqual(2, HttpStatTotal(vpp.Vppctl("show http stats"), "connection close errors received"))

	var workers uint64
	for thread := range s.CpusPerVppContainer {
		stats := vpp.Vppctl("show http stats version 3 thread %d", thread)
		values := StatTableValues(stats, "close received UNKNOWN")
		AssertEqual(2, len(values), stats)
		AssertEqual(uint64(1), values[0], stats)
		workers += values[1]
	}
	AssertEqual(uint64(1), workers)
}

func Http3CliTest(s *VethsSuite) {
	uri := "https://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	Log(serverVpp.Vppctl("http cli server http3-enabled listener add uri " + uri))
	o := clientVpp.Vppctl("http cli client http3 uri " + uri + "/show/version")
	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")
	httpCliMethodsEndToEnd(clientVpp, uri, "http3")
}

func Http3ClientFailedConnectMWTest(s *Http3Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	vpp := s.Containers.Vpp.VppInstance
	invalidAddress := net.ParseIP(s.VppAddr())
	invalidAddress = invalidAddress.To4()
	invalidAddress[3] += 5
	serverAddress := invalidAddress.String() + ":" + s.Ports.Port1

	s.StartNginx()

	uri := "https://" + serverAddress
	cmd := fmt.Sprintf("http client http3 timeout 5 uri %s", uri)
	o := vpp.Vppctl(cmd)
	Log(o)
	// depends who win race and timeout first, both outcomes are valid
	connectFailed := strings.Contains(o, "timeout") || strings.Contains(o, "failed to connect")
	AssertEqual(connectFailed, true)
	http3WaitClientSessionCleanup(vpp)
	// wait to be sure http or quic connection timers are not running
	time.Sleep(10 * time.Second)
	Log(vpp.Vppctl("show session verbose 2"))
}

func Http3ClientGetRepeatTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1

	s.StartNginx()

	uri := "https://" + serverAddress + "/64B"
	cmd := fmt.Sprintf("http client http3 repeat %d uri %s", 10, uri)
	o := vpp.Vppctl(cmd)
	Log(o)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(o, "10 request(s)")
	AssertNotContains(o, "error")
	o = vpp.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections established"))
	AssertEqual(1, HttpStatTotal(o, "application streams opened"))
	AssertEqual(1, HttpStatTotal(o, "application streams closed"))
	AssertEqual(10, HttpStatTotal(o, "requests sent"))
	AssertEqual(10, HttpStatTotal(o, "responses received"))

	logPath := s.Containers.Nginx.GetHostWorkDir() + "/" + s.Containers.Nginx.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	AssertNil(err)
	AssertContains(string(logContents), "conn_reqs=10")
}

func Http3ClientHostHeaderTest(s *Http3Suite) {
	var authority string
	hosts := 0
	listener, address, done, finish := http3RxServer(s, false, nil, func(_ *quic.Conn, stream *quic.Stream) error {
		headers, err := http3ReadExpectFrame(bufio.NewReader(stream), 1)
		if err != nil {
			return err
		}
		decode := qpack.NewDecoder().Decode(headers)
		for {
			field, err := decode()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			switch field.Name {
			case ":authority":
				authority = field.Value
			case "host":
				hosts++
			}
		}
		reply, err := http3ResponseTestHeaders("200", [][2]string{{"content-length", "0"}})
		if err != nil {
			return err
		}
		if _, err = stream.Write(reply); err != nil {
			return err
		}
		return stream.Close()
	})
	defer listener.Close()

	o := s.Containers.Vpp.VppInstance.Vppctl("http client http3 verbose timeout 5 authority example.com uri https://" +
		address + "/")
	Log(o)
	finish()
	AssertNil(<-done)
	AssertContains(o, "HTTP/3 200 OK")
	AssertEqual("example.com", authority)
	AssertEqual(0, hosts)
}

func Http3ClientGetMultiplexingTest(s *Http3Suite) {
	const requestCount = 1000
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1

	s.StartNginx()

	uri := "https://" + serverAddress + "/64B"
	cmd := fmt.Sprintf("http client http3 streams 10 repeat %d uri %s", requestCount, uri)

	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, fmt.Sprintf("%d request(s)", requestCount))
	AssertNotContains(o, "error")
	http3WaitClientSessionCleanup(vpp)
	o = vpp.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections established"))
	AssertEqual(10, HttpStatTotal(o, "application streams opened"))
	AssertEqual(10, HttpStatTotal(o, "application streams closed"))
	AssertEqual(requestCount, HttpStatTotal(o, "requests sent"))
	AssertEqual(requestCount, HttpStatTotal(o, "responses received"))
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(1, HttpStatTotal(stats, "connections established"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections closed"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections transport closed"), stats)

	// Nginx counts the QUIC connection until it has finished closing its streams.
	// The status request itself accounts for the remaining connection.
	client := NewHttpClient(3*time.Second, false)
	statusURL := "http://" + net.JoinHostPort(s.HostAddr(), s.Ports.Port2) + "/stub_status"
	Eventually(func() (string, error) {
		response, err := client.Get(statusURL)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return string(body), err
	}, defaultHttpTimeout, 100*time.Millisecond).Should(MatchRegexp(`(?m)^Active connections: 1[ \t\r]*$`),
		"Nginx should finish closing the QUIC connection before checking its log")
	// VPP pre-opens QUIC streams for the next requests. Closing an unused
	// stream can make Nginx log that it was still waiting for a request.
	logPath := s.Containers.Nginx.GetHostWorkDir() + "/" + s.Containers.Nginx.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	AssertNil(err)
	accessLog := string(logContents)
	AssertEqual(requestCount, strings.Count(accessLog, "\n"), "Nginx access log entries")
	AssertEqual(requestCount, strings.Count(accessLog, `"GET /64B HTTP/3.0" 200 64 `),
		"Nginx should log a complete response for every HTTP/3 request")
}

func http3WaitClientSessionCleanup(vpp *VppInstance) {
	EventuallyWithOffset(1, func() string {
		return strings.TrimSpace(vpp.Vppctl("show session"))
	}, defaultHttpTimeout, 100*time.Millisecond).Should(MatchRegexp(`^Thread \d+: no sessions(?:\r?\nThread \d+: no sessions)*$`),
		"every VPP thread must free all session records")
}

func http3ClientPostFile(s *VethsSuite, usePtr bool) {
	uri := "https://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	Log(serverVpp.Vppctl("http tps no-zc h3 uri " + uri))

	fileName := "/tmp/test_file.txt"
	Log(clientVpp.Container.Exec(false, "fallocate -l 10M "+fileName))
	Log(clientVpp.Container.Exec(false, "ls -la "+fileName))

	cmd := "http client post http3 verbose uri " + uri + "/test_file_10M file " + fileName
	if usePtr {
		cmd += " use-ptr"
	}
	o := clientVpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "HTTP/3 200 OK")
}

func Http3ClientPostTest(s *VethsSuite) {
	http3ClientPostFile(s, false)
}

func Http3ClientPostPtrTest(s *VethsSuite) {
	http3ClientPostFile(s, true)
}

// Withhold ACKs and the solicited RESET_STREAM until STOP_SENDING is retransmitted.
// This also keeps the response unacknowledged while request cancellation completes.
type http3EarlyPacketConn struct {
	quicTestUDPSocket
	mu         sync.Mutex
	retry      bool
	stops      []quic.StreamErrorCode
	dropped    int
	changed    chan struct{}
	requestFin *http3FinPacketConn
}

type http3EarlyRecorder struct{ conn *http3EarlyPacketConn }

func (c *http3EarlyPacketConn) AddProducer() qlogwriter.Recorder {
	return http3EarlyRecorder{conn: c}
}

func (c *http3EarlyPacketConn) SupportsSchemas(string) bool { return true }
func (r http3EarlyRecorder) Close() error                   { return nil }

func (r http3EarlyRecorder) RecordEvent(event qlogwriter.Event) {
	c := r.conn
	if c.requestFin != nil {
		c.requestFin.record(event)
	}
	packet, ok := event.(qlog.PacketReceived)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, frame := range packet.Frames {
		if stop, ok := frame.Frame.(*qlog.StopSendingFrame); ok && stop.StreamID == 0 {
			c.stops = append(c.stops, quic.StreamErrorCode(stop.ErrorCode))
			select {
			case c.changed <- struct{}{}:
			default:
			}
		}
	}
}

func (c *http3EarlyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	drop := c.retry && len(c.stops) == 1
	if drop {
		c.dropped++
	}
	c.mu.Unlock()
	if drop {
		return len(p), nil
	}
	return c.quicTestUDPSocket.WriteTo(p, addr)
}

func http3EarlyHeaders(fields []qpack.HeaderField) []byte {
	var headers bytes.Buffer
	encoder := qpack.NewEncoder(&headers)
	if len(fields) == 0 {
		headers.Write([]byte{0x00, 0x00})
	}
	for _, field := range fields {
		AssertNil(encoder.WriteField(field))
	}
	frame := quicvarint.Append(nil, 0x01)
	frame = quicvarint.Append(frame, uint64(headers.Len()))
	return append(frame, headers.Bytes()...)
}

func http3ReadEarlyResponseHeaders(stream *quic.Stream, status string, expectedAllow ...string) []qpack.HeaderField {
	reader := quicvarint.NewReader(stream)
	frameType, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(uint64(0x01), frameType)
	length, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(true, length < 4096)
	headers := make([]byte, int(length))
	_, err = io.ReadFull(stream, headers)
	AssertNil(err)
	decode := qpack.NewDecoder().Decode(headers)
	actual, allow := "", ""
	var fields []qpack.HeaderField
	for {
		field, err := decode()
		if err == io.EOF {
			break
		}
		AssertNil(err)
		fields = append(fields, field)
		if field.Name == ":status" {
			actual = field.Value
		}
		if field.Name == "allow" {
			allow = field.Value
		}
	}
	AssertEqual(status, actual)
	if len(expectedAllow) != 0 {
		AssertEqual(expectedAllow[0], allow)
	}
	return fields
}

func http3ReadEarlyResponse(stream *quic.Stream, status string, expectedAllow ...string) []byte {
	http3ReadEarlyResponseHeaders(stream, status, expectedAllow...)
	body, err := io.ReadAll(stream)
	AssertNil(err, "response must finish with FIN, without RESET_STREAM")
	return body
}

func http3CloseRequest(stream *quic.Stream, stopCode http3.ErrCode) {
	// If VPP sent STOP_SENDING first, quic-go reports the cause on the send context.
	if err := stream.Close(); err != nil {
		AssertMatchError(context.Cause(stream.Context()), &quic.StreamError{
			StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(stopCode), Remote: true,
		}, "unexpected peer cancellation when closing request: %v", err)
	}
}

func http3EarlyResponseTest(s *Http3Suite, mode string, complete bool, retry bool) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps fifo-size 8k no-zc h3 uri https://" + address))
	cleanup := quicCleanupCheck(5*time.Second, vpp)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer socket.Close()
	packets := &http3EarlyPacketConn{quicTestUDPSocket: socket, retry: retry, changed: make(chan struct{}, 1)}
	transport := quic.Transport{Conn: packets}
	if complete {
		packets.requestFin = newHttp3FinPacketConn(socket)
		transport.Conn = packets.requestFin
	}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	remote, err := net.ResolveUDPAddr("udp4", address)
	AssertNil(err)
	conn, err := transport.Dial(ctx, remote,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{DisablePathMTUDiscovery: true,
			InitialStreamReceiveWindow: 4096, MaxStreamReceiveWindow: 4096,
			Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return packets }})
	AssertNil(err)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	stream, err := conn.OpenStream()
	AssertNil(err)
	deadline, _ := ctx.Deadline()
	AssertNil(stream.SetDeadline(deadline))
	fields := []qpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: address}, {Name: ":path", Value: "/test_file_64"}}
	healthyRequest := http3EarlyHeaders(fields)
	status := "431"
	if mode == "501" {
		status = "501"
		fields[0].Value = "CONNECT"
		fields = append(fields, qpack.HeaderField{Name: ":protocol", Value: "unsupported"})
	} else if mode == "method" || mode == "scheme" {
		if mode == "scheme" {
			status = "421"
			fields[1].Value = "web+demo"
		} else {
			status = "501"
			fields[0].Value = "X-EXTENSION"
		}
		if !complete {
			fields = append(fields, qpack.HeaderField{Name: "content-length", Value: "2097152"})
		}
	} else if mode == "decoded" {
		fields = append(fields, qpack.HeaderField{Name: "x-test", Value: strings.Repeat("A", 8192)})
	} else if mode == "application" {
		status = "200"
		fields[3].Value = "/test_file_1M"
		fields = append(fields, qpack.HeaderField{Name: "content-length", Value: "2097152"})
	}
	request := http3EarlyHeaders(fields)
	if mode == "encoded" {
		request = quicvarint.Append(nil, 0x01)
		request = quicvarint.Append(request, 512<<10+1)
	} else if mode == "application" || ((mode == "method" || mode == "scheme") && !complete) {
		request = quicvarint.Append(request, 0x00)
		request = quicvarint.Append(request, 2<<20)
	}
	if complete {
		packets.requestFin.writeCompleteRequest(ctx, stream, request, remote, false)
	} else {
		_, err = stream.Write(request)
		AssertNil(err)
		finished := make(chan error, 1)
		go func() {
			// The upload exceeds the transport receive window and must be interrupted.
			_, err := stream.Write(make([]byte, 2<<20))
			finished <- err
		}()
		var writeErr error
		select {
		case writeErr = <-finished:
		case <-ctx.Done():
			AssertNil(ctx.Err(), "upload was not cancelled")
		}
		AssertMatchError(writeErr, &quic.StreamError{StreamID: stream.StreamID(),
			ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError), Remote: true})
	}
	// Exercise another stream before reading the early response.
	healthy, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(healthy.SetDeadline(deadline))
	healthyPrefixLen := len(healthyRequest)
	if complete {
		// Keep the sibling request open and incomplete so it cannot contribute
		// a STOP_SENDING to the connection's counters before we check them.
		healthyPrefixLen--
	}
	_, err = healthy.Write(healthyRequest[:healthyPrefixLen])
	AssertNil(err)
	if !complete {
		http3CloseRequest(healthy, http3.ErrCodeNoError)
	}
	body := http3ReadEarlyResponse(stream, status)
	if mode == "application" {
		// The response cannot fit in the peer's receive window before we start reading.
		// Verify all DATA bytes survive the request's solicited RESET_STREAM.
		reader := quicvarint.NewReader(bytes.NewReader(body))
		var received int64
		for {
			frameType, err := quicvarint.Read(reader)
			if err == io.EOF {
				break
			}
			AssertNil(err)
			AssertEqual(uint64(0x00), frameType)
			length, err := quicvarint.Read(reader)
			AssertNil(err)
			n, err := io.CopyN(io.Discard, reader, int64(length))
			AssertNil(err)
			received += n
		}
		AssertEqual(int64(1<<20), received)
	} else {
		AssertEmpty(body)
	}
	if complete {
		http3CheckCompletedRequestStopSending(vpp, stream.StreamID())
		AssertNil(healthy.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		_, err = healthy.Write(healthyRequest[healthyPrefixLen:])
		AssertNil(err)
		http3CloseRequest(healthy, http3.ErrCodeNoError)
	}
	AssertNotEmpty(http3ReadEarlyResponse(healthy, "200"))
	if retry {
		for {
			packets.mu.Lock()
			done := len(packets.stops) >= 2
			packets.mu.Unlock()
			if done {
				break
			}
			select {
			case <-packets.changed:
			case <-ctx.Done():
				AssertNil(ctx.Err(), "STOP_SENDING was not retransmitted")
			}
		}
	}
	packets.mu.Lock()
	stops := append([]quic.StreamErrorCode(nil), packets.stops...)
	dropped := packets.dropped
	packets.mu.Unlock()
	for _, code := range stops {
		AssertEqual(quic.StreamErrorCode(http3.ErrCodeNoError), code)
	}
	if retry {
		AssertNotEqual(0, dropped, "expected lost ACK / RESET_STREAM packets")
	}
	AssertNil(context.Cause(conn.Context()))
	AssertEqual(2, HttpStatTotal(vpp.Vppctl("show http stats"), "responses sent"))
	stats := vpp.Vppctl("show http stats version 3")
	wantHeaderRejections := 0
	if status == "431" {
		wantHeaderRejections = 1
	}
	responses := [6]int{2: 1}
	responses[status[0]-'0']++
	for class := 1; class <= 5; class++ {
		AssertEqual(responses[class], HttpStatTotal(stats, fmt.Sprintf("responses sent %dxx", class)), stats)
	}
	AssertEqual(2-wantHeaderRejections, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(2, HttpStatTotal(stats, "responses sent"), stats)
	AssertEqual(wantHeaderRejections, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEqual(0, HttpStatTotal(stats, "streams protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertNil(conn.CloseWithError(0, ""))
	cleanup()
}

func http3CheckCompletedRequestStopSending(vpp *VppInstance, streamID quic.StreamID) {
	// Wait until the request's QUIC stream is gone. The connection still holds
	// the sent-frame counts even if the client has not received those packets.
	streamMarker := fmt.Sprintf(" stream-id 0x%x conn ", streamID)
	var sessions string
	EventuallyWithOffset(1, func() string {
		sessions = vpp.Vppctl("show session verbose 2")
		return sessions
	}, defaultHttpTimeout, 100*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		ContainSubstring("tx frames:"),
		Not(ContainSubstring(streamMarker)),
	), "the completed request stream must close while the QUIC connection stays open")
	ExpectWithOffset(1, sessions).To(MatchRegexp(`(?m)^ *tx frames: reset-stream \d+ stop-sending 0 `),
		"VPP must not send STOP_SENDING for the completed request")
}

func Http3Early431UploadTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "encoded", false, true)
}

func Http3Early431DecodedUploadTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "decoded", false, false)
}

func Http3Early501UploadTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "501", false, false)
}

func Http3Early501CompletedRequestTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "501", true, false)
}

func Http3EarlyApplicationUploadTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "application", false, false)
}

func Http3EarlyUnsupportedMethodUploadTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "method", false, true)
}

func Http3EarlyUnsupportedMethodCompletedTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "method", true, false)
}

func Http3EarlyUnsupportedSchemeUploadTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "scheme", false, true)
}

func Http3EarlyUnsupportedSchemeCompletedTest(s *Http3Suite) {
	http3EarlyResponseTest(s, "scheme", true, false)
}

func Http3UnsupportedMethodTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	for _, method := range []string{"X-EXTENSION", "CONNECT-UDP", "get", "!#$%&'*+-.^_`|~0123456789"} {
		By("valid unsupported method " + method)
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(3 * time.Second)))
		_, err = stream.Write(http3EarlyHeaders([]qpack.HeaderField{
			{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: address}, {Name: ":path", Value: "/test_file_64"},
			{Name: "content-length", Value: "0"},
		}))
		AssertNil(err)
		http3CloseRequest(stream, http3.ErrCodeNoError)
		AssertEmpty(http3ReadEarlyResponse(stream, "501"))
		AssertNil(context.Cause(conn.Context()))
	}
}

func Http3MalformedMethodTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	base := []qpack.HeaderField{{Name: ":method", Value: "X-EXTENSION"},
		{Name: ":scheme", Value: "https"}, {Name: ":authority", Value: address},
		{Name: ":path", Value: "/test_file_64"}}
	type malformedRequest struct {
		name   string
		fields []qpack.HeaderField
	}
	var tests []malformedRequest
	for _, method := range []string{"", "BAD METHOD", " GET", "GET ", "G\tET", "G\rET", "G\nET", "G\x00ET", "G\x7fET", "G\x80ET", "G/ET", "G:ET", "G(ET"} {
		fields := append([]qpack.HeaderField(nil), base...)
		fields[0].Value = method
		tests = append(tests, malformedRequest{name: fmt.Sprintf("invalid method %q", method), fields: fields})
	}
	for i, field := range base {
		fields := append([]qpack.HeaderField(nil), base[:i]...)
		fields = append(fields, base[i+1:]...)
		tests = append(tests, malformedRequest{name: "missing " + field.Name, fields: fields})
	}
	for _, field := range []qpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":protocol", Value: "websocket"},
		{Name: ":status", Value: "200"}, {Name: "connection", Value: "close"},
		{Name: "content-length", Value: "invalid"}, {Name: "content-length", Value: "18446744073709551616"},
		{Name: "content-length", Value: ""},
		{Name: "Uppercase", Value: "invalid"},
		{Name: "", Value: "invalid"},
	} {
		fields := append([]qpack.HeaderField(nil), base...)
		fields = append(fields, field)
		tests = append(tests, malformedRequest{name: "invalid field " + field.Name, fields: fields})
	}
	fields := append([]qpack.HeaderField(nil), base[1:]...)
	fields = append(fields, qpack.HeaderField{Name: "x-test", Value: "value"}, base[0])
	tests = append(tests, malformedRequest{name: "method after regular field", fields: fields})
	for _, authority := range []string{"", "a", "missing-port"} {
		fields := append([]qpack.HeaderField(nil), base...)
		fields[0].Value = "CONNECT-UDP"
		fields[2].Value = authority
		tests = append(tests, malformedRequest{name: "disabled CONNECT-UDP with invalid authority", fields: fields})
	}
	for _, test := range tests {
		By(test.name)
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(3 * time.Second)))
		_, err = stream.Write(http3EarlyHeaders(test.fields))
		AssertNil(err)
		healthy, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(healthy.SetDeadline(time.Now().Add(3 * time.Second)))
		fields := append([]qpack.HeaderField(nil), base...)
		fields[0].Value = "GET"
		_, err = healthy.Write(http3EarlyHeaders(fields))
		AssertNil(err)
		http3CloseRequest(healthy, http3.ErrCodeNoError)
		_, err = stream.Read([]byte{0})
		AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(),
			ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
		AssertNotEmpty(http3ReadEarlyResponse(healthy, "200"))
		AssertNil(context.Cause(conn.Context()), "malformed request must only reset its stream")
	}
}

func Http3EmptyAuthorityTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	for _, method := range []string{"GET", "POST", "PUT", "X-EXTENSION", "CONNECT", "CONNECT-UDP", "extended CONNECT"} {
		fields := []qpack.HeaderField{{Name: ":method", Value: method}}
		if method != "CONNECT" {
			fields = append(fields, qpack.HeaderField{Name: ":scheme", Value: "https"},
				qpack.HeaderField{Name: ":path", Value: "/test_file_64"})
		}
		if method == "extended CONNECT" {
			fields[0].Value = "CONNECT"
			fields = append(fields, qpack.HeaderField{Name: ":protocol", Value: "unsupported"})
		}
		for _, authority := range []struct {
			name  string
			bytes []byte
		}{{"indexed", []byte{0xc0}}, {"literal", []byte{0x50, 0x00}}, {"Huffman", []byte{0x50, 0x80}}} {
			By(method + " with " + authority.name + " empty authority")
			var headers bytes.Buffer
			encoder := qpack.NewEncoder(&headers)
			for _, field := range fields {
				AssertNil(encoder.WriteField(field))
			}
			headers.Write(authority.bytes)
			frame := quicvarint.Append([]byte{0x01}, uint64(headers.Len()))
			frame = append(frame, headers.Bytes()...)
			stream, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(stream.SetDeadline(time.Now().Add(3 * time.Second)))
			_, err = stream.Write(frame)
			AssertNil(err)

			healthy, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(healthy.SetDeadline(time.Now().Add(3 * time.Second)))
			_, err = healthy.Write(http3EarlyHeaders([]qpack.HeaderField{
				{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
				{Name: ":authority", Value: address}, {Name: ":path", Value: "/test_file_64"},
				{Name: "cookie", Value: ""}, {Name: "user-agent", Value: ""},
			}))
			AssertNil(err)
			http3CloseRequest(healthy, http3.ErrCodeNoError)
			_, err = stream.Read([]byte{0})
			AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(),
				ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
			AssertNotEmpty(http3ReadEarlyResponse(healthy, "200"))
			AssertNil(context.Cause(conn.Context()), "empty authority must only reset its stream")
		}
	}
}

func Http3HeadResponseCloseTest(s *Http3Suite) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Port1)
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	listener, err := quic.ListenAddr(address,
		&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, &quic.Config{})
	AssertNil(err)
	defer listener.Close()
	for _, mode := range []string{"empty FIN", "partial HEADERS FIN", "reset"} {
		By(mode)
		done, release := make(chan struct{}), make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(done)
			ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
			defer cancel()
			conn, err := listener.Accept(ctx)
			AssertNil(err)
			defer conn.CloseWithError(0, "")
			control, err := conn.OpenUniStream()
			AssertNil(err)
			_, err = control.Write([]byte{0x00, 0x04, 0x00})
			AssertNil(err)
			stream, err := conn.AcceptStream(ctx)
			AssertNil(err)
			AssertNil(stream.SetDeadline(time.Now().Add(defaultHttpTimeout)))
			reader := quicvarint.NewReader(stream)
			frame, err := quicvarint.Read(reader)
			AssertNil(err)
			AssertEqual(uint64(0x01), frame)
			length, err := quicvarint.Read(reader)
			AssertNil(err)
			_, err = io.CopyN(io.Discard, stream, int64(length))
			AssertNil(err)
			if mode == "reset" {
				stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeMessageError))
			} else {
				if mode == "partial HEADERS FIN" {
					_, err = stream.Write([]byte{0x01, 0x03, 0x00})
					AssertNil(err)
				}
				AssertNil(stream.Close())
			}
			<-release
		}()
		started := time.Now()
		output := s.Containers.Vpp.VppInstance.Vppctl("http cli client http3 method head uri https://%s/echo", address)
		close(release)
		<-done
		AssertContains(output, "transport closed")
		AssertEqual(true, time.Since(started) < defaultHttpTimeout/2, "incomplete HEAD must fail before inactivity timeout")
	}
}

func http3ResponseTestListener(address string) (*quic.Listener, error) {
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	if err != nil {
		return nil, err
	}
	return quic.ListenAddr(address,
		&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, &quic.Config{})
}

func http3ResponseTestConnect(ctx context.Context, listener *quic.Listener) (*quic.Conn, error) {
	conn, err := listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	control, err := conn.OpenUniStream()
	if err == nil {
		_, err = control.Write([]byte{0x00, 0x04, 0x00})
	}
	if err != nil {
		conn.CloseWithError(0, "")
		return nil, err
	}
	return conn, nil
}

func http3ReadRequestHeaders(ctx context.Context, conn *quic.Conn, method string) (*quic.Stream, error) {
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err = stream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	reader := quicvarint.NewReader(stream)
	frameType, err := quicvarint.Read(reader)
	if err != nil {
		return nil, err
	}
	if frameType != 0x01 {
		return nil, fmt.Errorf("expected HEADERS, got %d", frameType)
	}
	length, err := quicvarint.Read(reader)
	if err != nil || length > 65536 {
		return nil, fmt.Errorf("invalid request HEADERS length %d: %v", length, err)
	}
	payload := make([]byte, int(length))
	if _, err = io.ReadFull(stream, payload); err != nil {
		return nil, err
	}
	decode := qpack.NewDecoder().Decode(payload)
	actual := ""
	for {
		field, err := decode()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if field.Name == ":method" {
			actual = field.Value
		}
	}
	if actual != method {
		return nil, fmt.Errorf("expected %s, got %s", method, actual)
	}
	return stream, nil
}

func http3ResponseTestHeaders(status string, fields [][2]string) ([]byte, error) {
	var payload bytes.Buffer
	encoder := qpack.NewEncoder(&payload)
	if err := encoder.WriteField(qpack.HeaderField{Name: ":status", Value: status}); err != nil {
		return nil, err
	}
	for _, field := range fields {
		if err := encoder.WriteField(qpack.HeaderField{Name: field[0], Value: field[1]}); err != nil {
			return nil, err
		}
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return http3FinFrame(0x01, payload.Bytes()), nil
}

func http3ResponseTests(s *Http3Suite, group string) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Port1)
	listener, err := http3ResponseTestListener(address)
	AssertNil(err)
	defer listener.Close()
	http3ResponseTestCases(s, group, listener)
}

func http3ResponseTestCases(s *Http3Suite, group string, listener *quic.Listener) {
	address := listener.Addr().String()
	var failures []string
	for _, tc := range httpResponseTestCases(group) {
		done, release := make(chan error, 1), make(chan struct{})
		go func() {
			done <- func() error {
				ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
				defer cancel()
				conn, err := http3ResponseTestConnect(ctx, listener)
				if err != nil {
					return err
				}
				defer conn.CloseWithError(0, "")
				stream, err := http3ReadRequestHeaders(ctx, conn, tc.method)
				if err != nil {
					return err
				}
				var wire []byte
				if tc.interim != "" {
					wire, err = http3ResponseTestHeaders(tc.interim, nil)
					if err != nil {
						return err
					}
				}
				if tc.fragmented {
					if _, err = stream.Write(wire); err != nil {
						return err
					}
					wire = nil
					time.Sleep(100 * time.Millisecond)
				}
				final, err := http3ResponseTestHeaders("200", tc.headers)
				if err != nil {
					return err
				}
				wire = append(wire, final...)
				if tc.body != "" {
					wire = append(wire, http3FinFrame(0x00, []byte(tc.body))...)
				}
				if _, err = stream.Write(wire); err != nil {
					return err
				}
				if tc.finish == "reset" {
					time.Sleep(100 * time.Millisecond)
					stream.CancelWrite(quic.StreamErrorCode(0x10c))
				} else if tc.finish == "" {
					if err = stream.Close(); err != nil {
						return err
					}
				}
				<-release
				return nil
			}()
		}()
		method := ""
		if tc.method == "HEAD" {
			method = "head"
		}
		timeout := 5
		if tc.finish == "timeout" {
			timeout = 1
		}
		started := time.Now()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client %s http3 verbose timeout %d uri https://%s/test", method, timeout, address)
		close(release)
		if tc.finish == "timeout" && time.Since(started) < 500*time.Millisecond {
			failures = append(failures, "HEAD timeout completed prematurely")
		}
		if !httpResponseTestPassed(tc, output, <-done) {
			failures = append(failures, tc.name)
		}
	}
	AssertEmpty(failures, "all response cases must satisfy framing and validation invariants")
}

func Http3InterimResponsesTest(s *Http3Suite) { http3ResponseTests(s, "interim") }

func Http3ClientDataBeforeHeadersTest(s *Http3Suite) {
	listener, err := http3ResponseTestListener(net.JoinHostPort(s.HostAddr(), s.Ports.Port1))
	AssertNil(err)
	defer listener.Close()
	for _, tc := range []struct {
		name, interim  string
		data           []byte
		unknown, reuse bool
	}{
		{name: "empty DATA before response headers"},
		{name: "DATA before response headers", data: []byte("x")},
		{name: "unknown frame then DATA", data: []byte("x"), unknown: true},
		{name: "DATA after 100", interim: "100", data: []byte("x")},
		{name: "DATA after 103", interim: "103", data: []byte("x")},
		{name: "DATA before headers on a reused request", data: []byte("x"), reuse: true},
	} {
		for _, method := range []string{"GET", "HEAD"} {
			for _, fragmented := range []bool{false, true} {
				By(fmt.Sprintf("%s, method %s, fragmented %t", tc.name, method, fragmented))
				ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
				done := make(chan struct{})
				go func() {
					defer GinkgoRecover()
					defer close(done)
					conn, err := http3ResponseTestConnect(ctx, listener)
					AssertNil(err)
					defer conn.CloseWithError(0, "")
					stream, err := http3ReadRequestHeaders(ctx, conn, method)
					AssertNil(err)
					if tc.reuse {
						interim, err := http3ResponseTestHeaders("103", nil)
						AssertNil(err)
						final, err := http3ResponseTestHeaders("200", [][2]string{{"content-length", "0"}})
						AssertNil(err)
						_, err = stream.Write(append(interim, final...))
						AssertNil(err)
						AssertNil(stream.Close())
						stream, err = http3ReadRequestHeaders(ctx, conn, method)
						AssertNil(err)
					}
					var wire []byte
					if tc.interim != "" {
						wire, err = http3ResponseTestHeaders(tc.interim, nil)
						AssertNil(err)
					}
					if tc.unknown {
						wire = append(wire, http3FinFrame(0x21, []byte("ignored"))...)
					}
					wire = append(wire, http3FinFrame(0x00, tc.data)...)
					if fragmented {
						for _, b := range wire {
							if _, err = stream.Write([]byte{b}); err != nil {
								break
							}
							time.Sleep(10 * time.Millisecond)
						}
					} else {
						_, err = stream.Write(wire)
						AssertNil(err)
					}
					select {
					case <-stream.Context().Done():
						if tc.interim != "" {
							AssertMatchError(context.Cause(stream.Context()), &quic.StreamError{
								StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
							return
						}
						AssertMatchError(context.Cause(stream.Context()), &quic.ApplicationError{
							ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameUnexpected), Remote: true})
					case <-ctx.Done():
						Fail("client did not reject DATA before final response headers")
					}
					select {
					case <-conn.Context().Done():
						AssertMatchError(context.Cause(conn.Context()), &quic.ApplicationError{
							ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameUnexpected), Remote: true})
					case <-ctx.Done():
						Fail("DATA before response HEADERS did not close the connection")
					}
				}()
				head, repeat := "", 1
				if method == "HEAD" {
					head = "head"
				}
				if tc.reuse {
					repeat = 2
				}
				output := s.Containers.Vpp.VppInstance.Vppctl("http client %s http3 repeat %d timeout 5 uri https://%s/test",
					head, repeat, listener.Addr().String())
				<-done
				cancel()
				AssertContains(output, "transport closed")
			}
		}
	}
}

func Http3HeadContentLengthTest(s *Http3Suite) { http3ResponseTests(s, "length") }

func Http3HeadClientReuseTest(s *Http3Suite) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Port1)
	listener, err := http3ResponseTestListener(address)
	AssertNil(err)
	defer listener.Close()
	var failures []string
	for _, delayed := range []bool{false, true} {
		done, release := make(chan error, 1), make(chan struct{})
		go func() {
			done <- func() error {
				ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
				defer cancel()
				conn, err := http3ResponseTestConnect(ctx, listener)
				if err != nil {
					return err
				}
				defer conn.CloseWithError(0, "")
				for i := 0; i < 2; i++ {
					stream, err := http3ReadRequestHeaders(ctx, conn, "HEAD")
					if err != nil {
						return err
					}
					frame, err := http3ResponseTestHeaders("200", [][2]string{{"content-length", "42"}})
					if err != nil {
						return err
					}
					if _, err = stream.Write(frame); err != nil {
						return err
					}
					if delayed {
						time.Sleep(100 * time.Millisecond)
					}
					if err = stream.Close(); err != nil {
						return err
					}
				}
				<-release
				return nil
			}()
		}()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client head http3 repeat 2 timeout 5 uri https://%s/test", address)
		close(release)
		wireErr := <-done
		Log("HEAD reuse delayed_FIN=%t output=%q wire_error=%v", delayed, output, wireErr)
		if wireErr != nil || !strings.Contains(output, "2 request(s)") || strings.Contains(output, "transport closed") {
			failures = append(failures, fmt.Sprintf("delayed FIN=%t", delayed))
		}
	}
	AssertEmpty(failures, "HEAD replies must permit the next request without an internal error")
	// Keep the same UDP socket: closing a QUIC listener need not release its
	// transport socket before a subsequent listener attempts to bind it.
	http3ResponseTestCases(s, "head-end", listener)
}

func Http3MethodsClientTest(s *Http3Suite) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Port1)
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	listener, err := quic.ListenAddr(address,
		&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, &quic.Config{})
	AssertNil(err)
	observed := make(chan string, 8)
	server := &http3.Server{Handler: httpMethodsClientHandler(3, observed)}
	defer server.Close()
	defer listener.Close()
	go func() {
		defer GinkgoRecover()
		_ = server.ServeListener(listener)
	}()
	httpMethodsClientRun(s.Containers.Vpp.VppInstance, address, "http3", observed)
}

func Http3SupportedMethodsTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http cli server http3-enabled listener add uri https://" + address))
	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	httpMethodsServerTest(client, "https://"+address)
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	for _, tc := range []struct{ method, path, body, status string }{
		{"HEAD", "/head-304", "", "304"},
		{"HEAD", "/head-304-known", "", "304"},
		{"HEAD", "/head-304", "head-upload", "304"},
		{"HEAD", "/head-304-known", "head-upload", "304"},
		{"HEAD", "/echo", "ping", "200"},
		{"HEAD", "/echo-stream", "ping", "200"},
		{"HEAD", "/show/version", "", "200"},
		{"HEAD", "/", "", "400"},
		{"OPTIONS", "*", "", "200"},
		{"OPTIONS", "/*", "", "200"},
		{"OPTIONS", "/%2A", "", "200"},
	} {
		By(fmt.Sprintf("%s %s, expected status %s", tc.method, tc.path, tc.status))
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		frame := http3EarlyHeaders([]qpack.HeaderField{
			{Name: ":method", Value: tc.method}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: address}, {Name: ":path", Value: tc.path},
			{Name: "content-length", Value: strconv.Itoa(len(tc.body))},
		})
		_, err = stream.Write(frame[:1])
		AssertNil(err)
		time.Sleep(10 * time.Millisecond)
		_, err = stream.Write(frame[1:])
		AssertNil(err)
		if tc.body != "" {
			_, err = stream.Write(append([]byte{0x00, byte(len(tc.body))}, []byte(tc.body)...))
			AssertNil(err)
		}
		http3CloseRequest(stream, http3.ErrCodeNoError)
		var allow []string
		if tc.method == "OPTIONS" {
			allow = []string{"GET, HEAD, OPTIONS"}
			if tc.path == "*" {
				allow[0] = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"
			}
		}
		if tc.status == "304" {
			fields := http3ReadEarlyResponseHeaders(stream, tc.status)
			var lengths []string
			for _, field := range fields {
				if field.Name == "content-length" {
					lengths = append(lengths, field.Value)
				}
				AssertNotEqual("transfer-encoding", field.Name)
			}
			if tc.path == "/head-304-known" {
				AssertEqual([]string{"42"}, lengths)
			} else {
				AssertEmpty(lengths)
			}
			body, err := io.ReadAll(stream)
			AssertNil(err, "HEAD 304 must finish with FIN without application EOF or stream reset")
			AssertEmpty(body, "HEAD 304 must not produce DATA frames")
		} else {
			AssertEmpty(http3ReadEarlyResponse(stream, tc.status, allow...), "bodyless response must have no DATA frames")
		}
	}
	for _, method := range []string{"GET", "POST", "PUT"} {
		request, err := http.NewRequest(method, "https://"+address+"/echo", strings.NewReader("method body"))
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		body, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertNil(response.Body.Close())
		AssertEqual("method body", string(body))
	}
	request, err := http.NewRequest("PUT", "https://"+address+"/show/version", strings.NewReader("method body"))
	AssertNil(err)
	response, err := client.Do(request)
	AssertNil(err)
	defer response.Body.Close()
	AssertHttpStatus(response, http.StatusMethodNotAllowed)
	AssertHttpHeaderWithValue(response, "Allow", "GET, HEAD, OPTIONS")
}

func Http3MaxHeaderListSizeTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	uri := "https://" + serverAddress
	Log(vpp.Vppctl("http tps fifo-size 8k no-zc h3 uri " + uri))

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	h3c := (&http3.Transport{}).NewClientConn(conn)
	req, err := http.NewRequest(http.MethodGet, uri+"/test_file_64", nil)
	AssertNil(err)
	req.Header = http.Header{"x-test": {strings.Repeat("A", 8192)}}
	stream, err := h3c.OpenRequestStream(context.Background())
	AssertNil(err)
	err = stream.SendRequestHeader(req)
	AssertNil(err)
	resp, err := stream.ReadResponse()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 431)
}

func Http3ServerHeadersFrameTooLargeTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)

	for _, length := range []uint64{512<<10 + 1, 1<<32 + 1, 1<<62 - 1} {
		for _, payloadLen := range []int{0, 1} {
			By(fmt.Sprintf("rejecting request HEADERS length %d with %d payload bytes", length, payloadLen))
			stream, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(stream.SetDeadline(time.Now().Add(3 * time.Second)))
			frame := quicvarint.Append(nil, 0x01)
			frame = quicvarint.Append(frame, length)
			frame = append(frame, make([]byte, payloadLen)...)
			// Keep the send side open: rejection must not depend on the rest of the payload or FIN.
			_, err = stream.Write(frame)
			AssertNil(err)

			reader := quicvarint.NewReader(stream)
			frameType, err := quicvarint.Read(reader)
			AssertNil(err, "expected an immediate HTTP error response")
			AssertEqual(uint64(0x01), frameType)
			responseLen, err := quicvarint.Read(reader)
			AssertNil(err)
			AssertEqual(true, responseLen < 4096, "error response must be small")
			response := make([]byte, int(responseLen))
			_, err = io.ReadFull(stream, response)
			AssertNil(err)
			decode := qpack.NewDecoder().Decode(response)
			status := ""
			for {
				field, err := decode()
				if err == io.EOF {
					break
				}
				AssertNil(err)
				if field.Name == ":status" {
					status = field.Value
				}
			}
			AssertEqual("431", status)
			_, err = stream.Read([]byte{0})
			AssertEqual(io.EOF, err, "error response must end with FIN")
			AssertNil(context.Cause(conn.Context()), "oversized request must not close the connection")
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		}
	}
}

func Http3ClientHeadersFrameTooLargeTest(s *Http3Suite) {
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1
	listener, err := quic.ListenAddr(serverAddress,
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	AssertNil(err)
	defer listener.Close()

	for _, length := range []uint64{512<<10 + 1, 1<<32 + 1, 1<<62 - 1} {
		for _, payloadLen := range []int{0, 1} {
			By(fmt.Sprintf("rejecting response HEADERS length %d with %d payload bytes", length, payloadLen))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer GinkgoRecover()
				defer close(done)
				conn, err := listener.Accept(ctx)
				AssertNil(err)
				defer conn.CloseWithError(0, "")
				control, err := conn.OpenUniStream()
				AssertNil(err)
				_, err = control.Write([]byte{0x00, 0x04, 0x00})
				AssertNil(err)
				stream, err := conn.AcceptStream(ctx)
				AssertNil(err)
				deadline, _ := ctx.Deadline()
				AssertNil(stream.SetDeadline(deadline))
				reader := quicvarint.NewReader(stream)
				frameType, err := quicvarint.Read(reader)
				AssertNil(err)
				AssertEqual(uint64(0x01), frameType)
				requestLen, err := quicvarint.Read(reader)
				AssertNil(err)
				_, err = io.CopyN(io.Discard, stream, int64(requestLen))
				AssertNil(err)

				frame := quicvarint.Append(nil, 0x01)
				frame = quicvarint.Append(frame, length)
				frame = append(frame, make([]byte, payloadLen)...)
				_, err = stream.Write(frame)
				AssertNil(err)
				select {
				case <-conn.Context().Done():
					expectedErr := quic.ApplicationError{
						ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad),
						Remote:    true,
					}
					AssertMatchError(context.Cause(conn.Context()), &expectedErr)
				case <-ctx.Done():
					Fail("client did not reject oversized response HEADERS")
				}
			}()

			o := s.Containers.Vpp.VppInstance.Vppctl("http client http3 timeout 5 uri https://" + serverAddress + "/")
			Log(o)
			AssertContains(o, "transport closed")
			<-done
		}
	}
}

func Http3ClientOversizedBodyTest(s *Http3Suite) {
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1
	listener, err := quic.ListenAddr(serverAddress,
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		&quic.Config{KeepAlivePeriod: 100 * time.Millisecond})
	AssertNil(err)
	defer listener.Close()

	for _, bodies := range [][][]byte{{[]byte("abcde")}, {[]byte("ab"), []byte("cde")}} {
		By(fmt.Sprintf("oversized response in %d DATA frames", len(bodies)))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		release := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(done)
			conn, err := listener.Accept(ctx)
			AssertNil(err)
			defer conn.CloseWithError(0, "")
			control, err := conn.OpenUniStream()
			AssertNil(err)
			_, err = control.Write([]byte{0x00, 0x04, 0x00})
			AssertNil(err)
			stream, err := conn.AcceptStream(ctx)
			AssertNil(err)
			deadline, _ := ctx.Deadline()
			AssertNil(stream.SetDeadline(deadline))
			reader := quicvarint.NewReader(stream)
			frameType, err := quicvarint.Read(reader)
			AssertNil(err)
			AssertEqual(uint64(0x01), frameType)
			requestLen, err := quicvarint.Read(reader)
			AssertNil(err)
			_, err = io.CopyN(io.Discard, stream, int64(requestLen))
			AssertNil(err)

			var headers bytes.Buffer
			encoder := qpack.NewEncoder(&headers)
			AssertNil(encoder.WriteField(qpack.HeaderField{Name: ":status", Value: "200"}))
			AssertNil(encoder.WriteField(qpack.HeaderField{Name: "content-length", Value: "4"}))
			AssertNil(encoder.Close())
			response := http3FinFrame(0x01, headers.Bytes())
			for _, body := range bodies {
				response = append(response, http3FinFrame(0x00, body)...)
			}
			_, err = stream.Write(response)
			AssertNil(err)

			// Keep the connection open until the CLI returns: closing it here
			// would notify the parent request and hide a missing stream reset.
			select {
			case <-release:
			case <-ctx.Done():
				Fail("client did not finish after the oversized response")
			}
		}()

		output := s.Containers.Vpp.VppInstance.Vppctl("http client http3 timeout 3 uri https://" + serverAddress + "/")
		close(release)
		<-done
		Log(output)
		AssertContains(output, "transport closed")
		AssertNotContains(output, "timeout")
	}
}

func Http3PeerResetStream(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStream()
	AssertNil(err)
	// Wait for VPP to open the application stream before resetting the incomplete request.
	_, err = stream.Write([]byte{0x01, 0x09})
	AssertNil(err)
	Eventually(func() int {
		return HttpStatTotal(vpp.Vppctl("show http stats"), "application streams opened")
	}, 3*time.Second, 50*time.Millisecond).Should(Equal(1))
	stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	Eventually(func() int {
		return HttpStatTotal(vpp.Vppctl("show http stats"), "streams reset by peer")
	}, 3*time.Second, 50*time.Millisecond).Should(Equal(1))
	AssertNil(conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""))
	checkCleanup()
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(1, HttpStatTotal(stats, "reset stream frames received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "reset stream received REQUEST_CANCELLED"), stats)
	AssertEqual(0, HttpStatTotal(stats, "reset stream requests sent"), stats)
	AssertNotContains(vpp.Vppctl("show http stats version 2"), "reset stream frames received")

	var workers uint64
	for thread := range s.CpusPerVppContainer {
		stats := vpp.Vppctl("show http stats version 3 thread %d", thread)
		values := StatTableValues(stats, "reset stream received REQUEST_CANCELLED")
		AssertEqual(2, len(values), stats)
		AssertEqual(uint64(1), values[0], stats)
		workers += values[1]
	}
	AssertEqual(uint64(1), workers)
}

// http3ResetPacketConn creates a packet-number gap before the invalid request.
// Subsequent client packets are suppressed so they cannot flush stranded reset.
type http3ResetPacketConn struct {
	quicTestUDPSocket
	mu              sync.Mutex
	sent            []qlog.PacketSent
	serverPending   map[qlog.PacketNumber]bool
	settingsPackets map[qlog.PacketNumber]bool
	settingsAcked   bool
	handshakeDone   bool
	armed           bool
	primerDropped   bool
	requestSent     bool
	requestPacket   qlog.PacketNumber
	requestAcked    bool
	changed         chan struct{}
}

type http3ResetRecorder struct{ conn *http3ResetPacketConn }

func (c *http3ResetPacketConn) AddProducer() qlogwriter.Recorder {
	return http3ResetRecorder{conn: c}
}

func (c *http3ResetPacketConn) SupportsSchemas(string) bool { return true }
func (r http3ResetRecorder) Close() error                   { return nil }

func (c *http3ResetPacketConn) notify() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

func (r http3ResetRecorder) RecordEvent(event qlogwriter.Event) {
	c := r.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	switch packet := event.(type) {
	case qlog.PacketSent:
		c.sent = append(c.sent, packet)
		if packet.Header.PacketType == qlog.PacketType1RTT {
			for _, frame := range packet.Frames {
				if stream, ok := frame.Frame.(*qlog.StreamFrame); ok {
					if stream.StreamID == 2 && stream.Offset == 0 {
						c.settingsPackets[packet.Header.PacketNumber] = true
					}
				}
			}
		}
	case qlog.PacketReceived:
		if packet.Header.PacketType != qlog.PacketType1RTT {
			return
		}
		for _, frame := range packet.Frames {
			if ack, ok := frame.Frame.(*qlog.AckFrame); ok {
				if c.requestSent && ack.AcksPacket(c.requestPacket) {
					c.requestAcked = true
				}
				for pn := range c.settingsPackets {
					if ack.AcksPacket(pn) {
						c.settingsAcked = true
					}
				}
			} else {
				if _, ok := frame.Frame.(*qlog.HandshakeDoneFrame); ok {
					c.handshakeDone = true
				}
				c.serverPending[packet.Header.PacketNumber] = true
			}
		}
	}
	c.notify()
}

func (c *http3ResetPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	length, count := 0, 0
	request, primer := false, false
	var requestPacket qlog.PacketNumber
	// qlog emits one event per QUIC packet before handing its datagram to WriteTo
	for length < len(p) && count < len(c.sent) {
		packet := c.sent[count]
		length += packet.Raw.Length
		count++
		if packet.Header.PacketType != qlog.PacketType1RTT {
			continue
		}
		for _, frame := range packet.Frames {
			switch f := frame.Frame.(type) {
			case *qlog.StreamFrame:
				if f.StreamID == 0 {
					request = true
					requestPacket = packet.Header.PacketNumber
				}
				primer = primer || (f.StreamID == 2 && f.Offset+f.Length > 3)
			case *qlog.AckFrame:
				if !c.armed {
					for pn := range c.serverPending {
						if f.AcksPacket(pn) {
							delete(c.serverPending, pn)
						}
					}
				}
			}
		}
	}
	if length != len(p) {
		return 0, fmt.Errorf("QUIC packet trace length %d does not match datagram length %d", length, len(p))
	}
	c.sent = c.sent[count:]
	if c.armed && (!request || c.requestSent) {
		c.primerDropped = c.primerDropped || primer
		c.notify()
		return len(p), nil
	}
	if request {
		c.requestSent = true
		c.requestPacket = requestPacket
	}
	n, err := c.quicTestUDPSocket.WriteTo(p, addr)
	c.notify()
	return n, err
}

func (c *http3ResetPacketConn) wait(ctx context.Context, ready func() bool) error {
	for {
		c.mu.Lock()
		done := ready()
		c.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-c.changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func http3SenInvalidReqExpectStreamError(s *Http3Suite, p []byte, expectedErrorCode http3.ErrCode) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer socket.Close()
	packets := &http3ResetPacketConn{
		quicTestUDPSocket: socket,
		serverPending:     make(map[qlog.PacketNumber]bool),
		settingsPackets:   make(map[qlog.PacketNumber]bool),
		changed:           make(chan struct{}, 1),
	}
	transport := quic.Transport{Conn: packets}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address, err := net.ResolveUDPAddr("udp4", serverAddress)
	AssertNil(err)
	conn, err := transport.Dial(ctx, address,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, SessionTicketsDisabled: true},
		&quic.Config{
			DisablePathMTUDiscovery: true,
			Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
				return packets
			},
		})
	AssertNil(err)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	// open control stream and send empty SETTINGS frame
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	serverControl, err := conn.AcceptUniStream(ctx)
	AssertNil(err)
	deadline, _ := ctx.Deadline()
	AssertNil(serverControl.SetReadDeadline(deadline))
	reader := quicvarint.NewReader(serverControl)
	streamType, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(uint64(0x00), streamType)
	frameType, err := quicvarint.Read(reader)
	AssertNil(err)
	AssertEqual(uint64(0x04), frameType)
	length, err := quicvarint.Read(reader)
	AssertNil(err)
	_, err = io.CopyN(io.Discard, serverControl, int64(length))
	AssertNil(err)

	// drain handshake and SETTINGS before introducing the packet gap
	AssertNil(packets.wait(ctx, func() bool {
		return packets.handshakeDone && packets.settingsAcked && len(packets.serverPending) == 0
	}), "handshake and SETTINGS must be acknowledged")
	packets.mu.Lock()
	packets.armed = true
	packets.mu.Unlock()
	// empty unknown control frame
	_, err = control.Write([]byte{0x21, 0x00})
	AssertNil(err)
	AssertNil(packets.wait(ctx, func() bool { return packets.primerDropped }), "expected packet gap before request")
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetDeadline(deadline))
	_, err = stream.Write(p)
	AssertNil(err)
	AssertNil(packets.wait(ctx, func() bool { return packets.requestAcked }), "request must be acknowledged")
	_, err = stream.Read([]byte{0})
	AssertNotNil(err, "expected stream reset")
	Log(err)
	expectedErr := quic.StreamError{
		StreamID:  stream.StreamID(),
		ErrorCode: quic.StreamErrorCode(expectedErrorCode),
		Remote:    true,
	}
	AssertMatchError(err, &expectedErr, "expected error code "+expectedErrorCode.String())
	select {
	case <-stream.Context().Done():
		AssertMatchError(context.Cause(stream.Context()), &expectedErr, "expected STOP_SENDING")
	case <-ctx.Done():
		Fail("expected STOP_SENDING")
	}
	AssertNil(context.Cause(conn.Context()), "stream reset must not close the connection")
}

func Http3ClientRequestIncompleteTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStream()
	AssertNil(err)
	// End the request with FIN before sending its headers.
	AssertNil(stream.Close())
	// server should reset stream with H3_REQUEST_INCOMPLETE
	AssertNil(stream.SetReadDeadline(time.Now().Add(3 * time.Second)))
	_, err = stream.Read([]byte{0})
	AssertNotNil(err, "expected stream reset")
	Log(err)
	expectedErr := quic.StreamError{
		StreamID:  stream.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeRequestIncomplete),
		Remote:    true,
	}
	AssertMatchError(err, &expectedErr, "expected error code H3_REQUEST_INCOMPLETE")
}

func http3FinFrame(frameType uint64, payload []byte) []byte {
	frame := quicvarint.Append(nil, frameType)
	frame = quicvarint.Append(frame, uint64(len(payload)))
	return append(frame, payload...)
}

func http3FinHeaders(method, path, contentLength string) []byte {
	var headers bytes.Buffer
	encoder := qpack.NewEncoder(&headers)
	for _, field := range []qpack.HeaderField{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: path},
	} {
		AssertNil(encoder.WriteField(field))
	}
	if contentLength != "" {
		AssertNil(encoder.WriteField(qpack.HeaderField{Name: "content-length", Value: contentLength}))
	}
	AssertNil(encoder.Close())
	return http3FinFrame(0x01, headers.Bytes())
}

func http3FinReadResponse(stream *quic.Stream, bodyLength int) {
	response, err := io.ReadAll(stream)
	AssertNil(err, "expected a complete response and FIN")
	reader := bytes.NewReader(response)
	status := ""
	var body []byte
	for reader.Len() != 0 {
		frameType, err := quicvarint.Read(reader)
		AssertNil(err)
		length, err := quicvarint.Read(reader)
		AssertNil(err)
		AssertEqual(true, length <= uint64(reader.Len()))
		payload := make([]byte, int(length))
		_, err = io.ReadFull(reader, payload)
		AssertNil(err)
		switch frameType {
		case 0x01:
			decode := qpack.NewDecoder().Decode(payload)
			for {
				field, err := decode()
				if err == io.EOF {
					break
				}
				AssertNil(err)
				if field.Name == ":status" {
					status = field.Value
				}
			}
		case 0x00:
			body = append(body, payload...)
		}
	}
	AssertEqual("200", status)
	AssertEqual(bodyLength, len(body))
}

// QUIC can packetize Write and Close separately. Hold request data without FIN
// until the server acknowledges a packet carrying FIN, so it sees the final
// stream size before it can respond to the complete request.
type http3FinPacketConn struct {
	quicTestUDPSocket
	mu                 sync.Mutex
	sent               []qlog.PacketSent
	held               [][]byte
	finPackets         map[qlog.PacketNumber]bool
	finAcknowledged    bool
	handshakeConfirmed chan struct{}
	requestHeld        chan struct{}
	finAck             chan struct{}
}

func newHttp3FinPacketConn(socket quicTestUDPSocket) *http3FinPacketConn {
	return &http3FinPacketConn{
		quicTestUDPSocket:  socket,
		finPackets:         make(map[qlog.PacketNumber]bool),
		handshakeConfirmed: make(chan struct{}),
		requestHeld:        make(chan struct{}, 1),
		finAck:             make(chan struct{}),
	}
}

func (c *http3FinPacketConn) record(event qlogwriter.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finAcknowledged {
		return
	}
	switch packet := event.(type) {
	case qlog.ConnectionStateUpdated:
		if packet.State == qlog.ConnectionStateHandshakeConfirmed {
			close(c.handshakeConfirmed)
		}
	case qlog.PacketSent:
		c.sent = append(c.sent, packet)
	case qlog.PacketReceived:
		if packet.Header.PacketType != qlog.PacketType1RTT {
			return
		}
		for _, frame := range packet.Frames {
			if ack, ok := frame.Frame.(*qlog.AckFrame); ok {
				for number := range c.finPackets {
					if ack.AcksPacket(number) {
						c.finAcknowledged = true
						c.sent = nil
						close(c.finAck)
						return
					}
				}
			}
		}
	}
}

func (c *http3FinPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finAcknowledged {
		return c.quicTestUDPSocket.WriteTo(p, addr)
	}
	// qlog records each QUIC packet before its datagram reaches WriteTo.
	length, count := 0, 0
	request, fin := false, false
	for length < len(p) && count < len(c.sent) {
		packet := c.sent[count]
		length += packet.Raw.Length
		count++
		if packet.Header.PacketType != qlog.PacketType1RTT {
			continue
		}
		for _, frame := range packet.Frames {
			if stream, ok := frame.Frame.(*qlog.StreamFrame); ok && stream.StreamID == 0 {
				request = true
				if stream.Fin {
					fin = true
					c.finPackets[packet.Header.PacketNumber] = true
				}
			}
		}
	}
	if length != len(p) {
		return 0, fmt.Errorf("QUIC packet trace length %d does not match datagram length %d", length, len(p))
	}
	c.sent = c.sent[count:]
	if request && !fin {
		c.held = append(c.held, bytes.Clone(p))
		select {
		case c.requestHeld <- struct{}{}:
		default:
		}
		return len(p), nil
	}
	return c.quicTestUDPSocket.WriteTo(p, addr)
}

func (c *http3FinPacketConn) release(addr net.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.held {
		if _, err := c.quicTestUDPSocket.WriteTo(p, addr); err != nil {
			return err
		}
	}
	c.held = nil
	return nil
}

func (c *http3FinPacketConn) writeCompleteRequest(ctx context.Context, stream *quic.Stream, request []byte, addr net.Addr, splitFin bool) {
	AssertEqual(quic.StreamID(0), stream.StreamID(), "the FIN packet gate tracks the first request stream")
	select {
	case <-c.handshakeConfirmed:
	case <-ctx.Done():
		Fail("QUIC handshake was not confirmed")
	}
	n, err := stream.Write(request)
	AssertNil(err)
	AssertEqual(len(request), n)
	if splitFin {
		// Exercise separate request-data and FIN packets.
		select {
		case <-c.requestHeld:
		case <-ctx.Done():
			Fail("request data was not packetized before Close")
		}
	}
	AssertNil(stream.Close())
	select {
	case <-c.finAck:
	case <-ctx.Done():
		Fail("VPP did not acknowledge the request FIN")
	}
	AssertNil(c.release(addr))
}

func http3ConnectWithFinGate(ctx context.Context, hostAddress, serverAddress string) (*quic.Conn, *http3FinPacketConn, func()) {
	address, err := net.ResolveUDPAddr("udp4", serverAddress)
	AssertNil(err)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(hostAddress)})
	AssertNil(err)
	packets := newHttp3FinPacketConn(socket)
	transport := quic.Transport{Conn: packets}
	closeTransport := func() {
		transport.Close()
		socket.Close()
	}
	conn, err := transport.Dial(ctx, address,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, SessionTicketsDisabled: true},
		&quic.Config{DisablePathMTUDiscovery: true,
			Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
				return http3TraceFunc(packets.record)
			}})
	if err != nil {
		closeTransport()
	}
	AssertNil(err)
	return conn, packets, closeTransport
}

func http3FinCompleteRequest(s *Http3Suite, serverAddress string, request []byte, bodyLength int, splitFin bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, packets, closeTransport := http3ConnectWithFinGate(ctx, s.HostAddr(), serverAddress)
	defer closeTransport()
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStream()
	AssertNil(err)
	deadline, _ := ctx.Deadline()
	AssertNil(stream.SetDeadline(deadline))
	packets.writeCompleteRequest(ctx, stream, request, conn.RemoteAddr(), splitFin)
	http3FinReadResponse(stream, bodyLength)
}

func Http3RequestFinCompleteTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	get := http3FinHeaders(http.MethodGet, "/test_file_64", "")
	post := http3FinHeaders(http.MethodPost, "/test_file_4", "4")
	for _, tc := range []struct {
		name       string
		request    []byte
		bodyLength int
		splitFin   bool
	}{
		{"headers", get, 64, false},
		{"zero content length", http3FinHeaders(http.MethodGet, "/test_file_64", "0"), 64, false},
		{"empty DATA after body", append(append(bytes.Clone(post), http3FinFrame(0x00, []byte("abcd"))...), http3FinFrame(0x00, nil)...), 0, false},
		{"complete DATA", append(bytes.Clone(post), http3FinFrame(0x00, []byte("abcd"))...), 0, false},
		{"multiple DATA frames", append(append(bytes.Clone(post), http3FinFrame(0x00, []byte("ab"))...), http3FinFrame(0x00, []byte("cd"))...), 0, false},
		{"empty DATA", append(append(bytes.Clone(post), http3FinFrame(0x00, nil)...), http3FinFrame(0x00, []byte("abcd"))...), 0, false},
		{"unknown frames", append(append(http3FinFrame(0x21, []byte("padding")), get...), http3FinFrame(0x21, nil)...), 64, true},
	} {
		By(tc.name)
		http3FinCompleteRequest(s, serverAddress, tc.request, tc.bodyLength, tc.splitFin)
	}
	checkCleanup()
}

func Http3RequestFinErrorsTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	get := http3FinHeaders(http.MethodGet, "/test_file_64", "")
	post := http3FinHeaders(http.MethodPost, "/test_file_4", "5")
	for _, tc := range []struct {
		name             string
		request          []byte
		code             http3.ErrCode
		connection       bool
		canFailBeforeFin bool
	}{
		{"no headers", nil, http3.ErrCodeRequestIncomplete, false, false},
		{"frame boundary before headers", http3FinFrame(0x21, []byte("padding")), http3.ErrCodeRequestIncomplete, false, false},
		{"partial frame type", []byte{0x40}, http3.ErrCodeFrameError, true, false},
		{"missing frame length", []byte{0x01}, http3.ErrCodeFrameError, true, false},
		{"partial frame length", []byte{0x01, 0x40}, http3.ErrCodeFrameError, true, false},
		{"missing HEADERS payload", []byte{0x01, 0x03}, http3.ErrCodeFrameError, true, false},
		{"truncated HEADERS", get[:len(get)-1], http3.ErrCodeFrameError, true, false},
		{"truncated DATA", append(bytes.Clone(post), 0x00, 0x05, 'a'), http3.ErrCodeFrameError, true, false},
		{"truncated unknown frame", []byte{0x21, 0x03, 'a'}, http3.ErrCodeFrameError, true, false},
		{"truncated trailing unknown frame", append(bytes.Clone(post), 0x21, 0x03, 'a'), http3.ErrCodeFrameError, true, false},
		{"truncated frame after body", append(append(bytes.Clone(post), http3FinFrame(0x00, []byte("abcde"))...), 0x21, 0x03, 'a'), http3.ErrCodeFrameError, true, false},
		{"partial trailing frame header", append(bytes.Clone(post), 0x40), http3.ErrCodeFrameError, true, false},
		{"missing body", post, http3.ErrCodeMessageError, false, false},
		{"short body", append(bytes.Clone(post), http3FinFrame(0x00, []byte("abcd"))...), http3.ErrCodeMessageError, false, false},
		{"long body", append(bytes.Clone(post), http3FinFrame(0x00, []byte("abcdef"))...), http3.ErrCodeMessageError, false, true},
		{"extra DATA frame", append(append(bytes.Clone(post), http3FinFrame(0x00, []byte("abcde"))...), http3FinFrame(0x00, []byte("f"))...), http3.ErrCodeMessageError, false, true},
		{"prior stream error", http3FinFrame(0x01, []byte{0, 0, 0xd7, 0xc1}), http3.ErrCodeMessageError, false, true},
		{"prior connection error", http3FinFrame(0x00, []byte("a")), http3.ErrCodeFrameUnexpected, true, true},
	} {
		func() {
			By(fmt.Sprintf("%s: %s", tc.name, tc.code))
			waitForBody := !tc.canFailBeforeFin && tc.code == http3.ErrCodeMessageError
			if waitForBody {
				// Only the current connection may contribute to the session checks below.
				checkCleanup()
			}
			ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
			defer cancel()
			var conn *quic.Conn
			var packets *http3FinPacketConn
			if tc.canFailBeforeFin && !tc.connection {
				var closeTransport func()
				conn, packets, closeTransport = http3ConnectWithFinGate(ctx, s.HostAddr(), serverAddress)
				defer closeTransport()
			} else {
				conn = H3ClientConnect(serverAddress)
			}
			defer conn.CloseWithError(0, "")
			// The FIN gate tracks the first bidirectional stream.
			stream, err := conn.OpenStream()
			AssertNil(err)
			// Leave another request waiting for its last header byte. Stream errors
			// must allow it to finish; framing errors must terminate it too.
			healthy, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(healthy.SetDeadline(time.Now().Add(3 * time.Second)))
			_, err = healthy.Write(get[:len(get)-1])
			AssertNil(err)
			AssertNil(stream.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
			if packets != nil {
				// Hold the invalid bytes until VPP has acknowledged the request FIN.
				packets.writeCompleteRequest(ctx, stream, tc.request, conn.RemoteAddr(), true)
			} else {
				if len(tc.request) != 0 {
					_, err = stream.Write(tc.request)
					AssertNil(err)
				}
				if waitForBody {
					http3WaitForIncompleteBody(vpp, stream.StreamID(), len(tc.request))
					AssertNil(context.Cause(stream.Context()), "peer stopped the request before FIN")
				}
				AssertNil(stream.Close())
			}
			AssertNil(stream.SetReadDeadline(time.Now().Add(3 * time.Second)))
			_, err = stream.Read([]byte{0})
			AssertNil(healthy.SetDeadline(time.Now().Add(3 * time.Second)))
			if tc.connection {
				expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(tc.code), Remote: true}
				AssertMatchError(err, &expected)
				_, err = healthy.Read([]byte{0})
				AssertMatchError(err, &expected)
			} else {
				expected := quic.StreamError{StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(tc.code), Remote: true}
				AssertMatchError(err, &expected)
				AssertNil(context.Cause(conn.Context()), "stream error must not close the connection")
				_, err = healthy.Write(get[len(get)-1:])
				AssertNil(err)
				http3CloseRequest(healthy, http3.ErrCodeNoError)
				http3FinReadResponse(healthy, 64)
			}
		}()
	}
	checkCleanup()
}

const http3EmptyRxFIFOPrefix = `(?m)^ +Rx fifo: cursize 0 [^\r\n]*\r?\n +head `

// Callers isolate the QUIC connection so the stream ID identifies one session.
func http3QuicStreamSession(streamID quic.StreamID) func(string) string {
	streamMarker := fmt.Sprintf(" stream-id 0x%x conn ", streamID)
	return func(output string) string {
		for section := range strings.SplitSeq(output, "\n[") {
			header, _, _ := strings.Cut(section, "\n")
			if strings.Contains(header, "[Q] stream ") && strings.Contains(header, streamMarker) {
				return section
			}
		}
		return ""
	}
}

func http3WaitForIncompleteBody(vpp *VppInstance, streamID quic.StreamID, requestBytes int) {
	// The RX FIFO head reaches the request length once HTTP/3 consumes the data.
	// In the same snapshot the request must still be waiting for the rest of its body.
	drained := fmt.Sprintf(http3EmptyRxFIFOPrefix+`%d tail %d `, requestBytes, requestBytes)
	EventuallyWithOffset(1, func() string {
		return vpp.Vppctl("show session verbose 2")
	}, defaultHttpTimeout, 100*time.Millisecond).Should(And(
		ContainSubstring("req state: transport io more data"),
		WithTransform(http3QuicStreamSession(streamID), And(MatchRegexp(`^[^\r\n]*\bESTABLISHED\b`), MatchRegexp(drained))),
	), "VPP should consume the available request bytes and keep the stream open until FIN")
}

func Http3ServerHeadersPrefixTest(s *Http3Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http tps no-zc h3 uri https://" + address))
	for _, prefix := range [][]byte{nil, {0}, {0, 0}} {
		By(fmt.Sprintf("HEADERS with %d prefix bytes and no FIN", len(prefix)))
		conn := H3ClientConnect(address)
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(3 * time.Second)))
		_, err = stream.Write(http3FinFrame(1, prefix))
		AssertNil(err)
		// The declared frame size is already invalid; rejecting it must not wait for FIN.
		_, err = stream.Read([]byte{0})
		if len(prefix) < 2 {
			expected := &quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameError), Remote: true}
			AssertMatchError(err, expected)
			select {
			case <-conn.Context().Done():
				AssertMatchError(context.Cause(conn.Context()), expected)
			case <-time.After(3 * time.Second):
				Fail("connection context was not cancelled after H3_FRAME_ERROR")
			}
		} else {
			// An empty decoded section lacks mandatory pseudo-headers, but its framing is valid.
			AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
			AssertNil(context.Cause(conn.Context()))
			healthy, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(healthy.SetDeadline(time.Now().Add(3 * time.Second)))
			_, err = healthy.Write(http3FinHeaders("GET", "/test_file_64", "0"))
			AssertNil(err)
			http3CloseRequest(healthy, http3.ErrCodeNoError)
			http3FinReadResponse(healthy, 64)
		}
		AssertNil(conn.CloseWithError(0, ""))
	}
}

func Http3ClientHeadersPrefixTest(s *Http3Suite) {
	for _, trailer := range []bool{false, true} {
		for _, prefix := range [][]byte{nil, {0}} {
			By(fmt.Sprintf("response HEADERS with %d prefix bytes, trailer=%t", len(prefix), trailer))
			listener, address, done, _ := http3StreamingRxServer(s, true, func(conn *quic.Conn, stream *quic.Stream) error {
				frame := http3FinFrame(1, prefix)
				if trailer {
					frame = append(http3EarlyHeaders([]qpack.HeaderField{{Name: ":status", Value: "200"}}), frame...)
				}
				if _, err := stream.Write(frame); err != nil {
					return err
				}
				select {
				case <-conn.Context().Done():
					AssertMatchError(context.Cause(conn.Context()), &quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameError), Remote: true})
				case <-time.After(3 * time.Second):
					return fmt.Errorf("client did not close the connection for a short HEADERS prefix")
				}
				return nil
			})
			output := s.Containers.Vpp.VppInstance.Vppctl("http client http3 timeout 5 uri https://" + address + "/")
			AssertContains(output, "transport closed")
			AssertNil(<-done)
			AssertNil(listener.Close())
		}
	}
}

func Http3MissingPseudoHeaderTest(s *Http3Suite) {
	// method pseudo header is missing
	// server should reset stream with H3_MESSAGE_ERROR
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x0D, 0x00, 0x00, 0xD7, 0x50, 0x01, 0x61,
			0xC1, 0x23, 0x61, 0x62, 0x63, 0x01, 0x5A,
		},
		http3.ErrCodeMessageError)
}

func Http3MissingSchemePseudoHeaderTest(s *Http3Suite) {
	// scheme pseudo header is missing
	// server should reset stream with H3_MESSAGE_ERROR
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x07, 0x00, 0x00, 0xD1, 0x50, 0x01, 0x61,
			0xC1,
		},
		http3.ErrCodeMessageError)
}

func Http3MissingPathPseudoHeaderTest(s *Http3Suite) {
	// path pseudo header is missing
	// server should reset stream with H3_MESSAGE_ERROR
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x07, 0x00, 0x00, 0xD1, 0xD7, 0x50, 0x01,
			0x61,
		},
		http3.ErrCodeMessageError)
}

func Http3MissingAuthorityPseudoHeaderTest(s *Http3Suite) {
	// authority pseudo header is missing
	// server should reset stream with H3_MESSAGE_ERROR
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x05, 0x00, 0x00, 0xD1, 0xD7, 0xC1,
		},
		http3.ErrCodeMessageError)
}

func Http3ConnectWithSchemePathPseudoHeadersTest(s *Http3Suite) {
	// plain CONNECT request must omit scheme and path pseudo headers
	// server should reset stream with H3_MESSAGE_ERROR
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x08, 0x00, 0x00, 0xCF, 0xD7, 0xC1, 0x50,
			0x01, 0x61,
		},
		http3.ErrCodeMessageError)
}

func Http3PseudoHeaderAfterRegularTest(s *Http3Suite) {
	// pseudo header after regular header
	// server should reset stream with H3_MESSAGE_ERROR
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x14, 0x00, 0x00, 0xD7, 0x50, 0x01, 0x61,
			0xC1, 0x23, 0x61, 0x62, 0x63, 0x01, 0x5A, 0x23,
			0x61, 0x62, 0x63, 0x01, 0x5A, 0xD1,
		},
		http3.ErrCodeMessageError)
}

func Http3DataBeforeHeadersTest(s *Http3Suite) {
	http3SendReqExpectConnError(s, []byte{0x00, 0x01, 0xEE}, http3.ErrCodeFrameUnexpected)
}

func Http3LongerDataThanContentLengthTest(s *Http3Suite) {
	// content-length is 4, but DATA frame has 5 bytes
	http3SenInvalidReqExpectStreamError(
		s,
		[]byte{
			0x01, 0x0B, 0x00, 0x00, 0xD4, 0xD7, 0xC1, 0x50,
			0x01, 0x61, 0x54, 0x01, 0x34, 0x00, 0x05, 0x78,
			0x78, 0x78, 0x78, 0x78,
		},
		http3.ErrCodeMessageError)
	stats := s.Containers.Vpp.VppInstance.Vppctl("show http stats version 3")
	AssertEqual(1, HttpStatTotal(stats, "streams reset by protocol"), stats)
	AssertEqual(0, HttpStatTotal(stats, "streams reset by peer"), stats)
	AssertEqual(1, HttpStatTotal(stats, "reset stream requests sent"), stats)
	AssertEqual(1, HttpStatTotal(stats, "reset stream sent MESSAGE_ERROR"), stats)
}

func Http3HalfClosedBeforeAllDataTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStream()
	AssertNil(err)
	// content-length is 5, but DATA frame has 4 bytes and then FIN
	_, err = stream.Write([]byte{
		0x01, 0x13, 0x00, 0x00, 0xD4, 0xD7, 0x51, 0x07,
		0x2F, 0x75, 0x70, 0x6C, 0x6F, 0x61, 0x64, 0x50,
		0x01, 0x61, 0x54, 0x01, 0x35, 0x00, 0x04, 0x78,
		0x78, 0x78, 0x78,
	})
	AssertNil(err)
	AssertNil(stream.Close())

	stream.SetReadDeadline(time.Now().Add(time.Second))
	_, err = stream.Read([]byte{0})
	AssertNotNil(err, "expected stream reset")
	Log(err)
	expectedErr := quic.StreamError{
		StreamID:  stream.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError),
		Remote:    true,
	}
	AssertMatchError(err, &expectedErr, "expected error code "+http3.ErrCodeMessageError.String())
}

func http3SendCtrlExpectConnError(s *Http3Suite, p []byte, expectedErrorCode http3.ErrCode) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenUniStream()
	AssertNil(err)
	stream.Write(append([]byte{0x00}, p[:]...))
	select {
	case <-conn.Context().Done():
		err := context.Cause(conn.Context())
		Log(err)
		expectedErr := quic.ApplicationError{
			ErrorCode: quic.ApplicationErrorCode(expectedErrorCode),
			Remote:    true,
		}
		AssertMatchError(err, &expectedErr, "expected connection error "+expectedErrorCode.String())
	case <-time.After(time.Second):
		AssertNotNil(nil, "timeout")
	}
	checkCleanup()
}

func http3SendReqExpectConnError(s *Http3Suite, p []byte, expectedErrorCode http3.ErrCode) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	conn := H3ClientConnect(serverAddress)
	stream, err := conn.OpenStream()
	AssertNil(err)
	stream.Write(p)
	select {
	case <-conn.Context().Done():
		err := context.Cause(conn.Context())
		Log(err)
		expectedErr := quic.ApplicationError{
			ErrorCode: quic.ApplicationErrorCode(expectedErrorCode),
			Remote:    true,
		}
		AssertMatchError(err, &expectedErr, "expected connection error "+expectedErrorCode.String())
	case <-time.After(time.Second):
		AssertNotNil(nil, "timeout")
	}
}

func Http3ReservedFrameTest(s *Http3Suite) {
	// frame type 0x06 is reserved (PING in h2)
	http3SendCtrlExpectConnError(s, []byte{0x06, 0x02, 0x00, 0x00}, http3.ErrCodeFrameUnexpected)
}

func Http3DataFrameOnCtrlStreamTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x01, 0x02, 0x0A, 0x0B}, http3.ErrCodeFrameUnexpected)
}

func Http3GoawayOnReqStreamTest(s *Http3Suite) {
	http3SendReqExpectConnError(s, []byte{0x07, 0x02, 0x7B, 0xBD}, http3.ErrCodeFrameUnexpected)
}

type http3TraceFunc func(qlogwriter.Event)

func (f http3TraceFunc) AddProducer() qlogwriter.Recorder { return f }
func (f http3TraceFunc) SupportsSchemas(string) bool      { return true }
func (f http3TraceFunc) RecordEvent(e qlogwriter.Event)   { f(e) }
func (f http3TraceFunc) Close() error                     { return nil }

func Http3UnknownFrameOnReqStreamTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	uri := "https://" + serverAddress
	Log(vpp.Vppctl("http tps no-zc h3 uri " + uri))

	for _, tc := range []struct {
		length         uint64
		payloadLen     int
		closeAfterStop bool
	}{
		{16, 16, false},
		{1, 0, false},
		{1 << 32, 2, false},
		{1<<32 + 1, 2, false},
		{0x001fffff00000000, 2, false},
		{16, 16, true},
		{1, 0, true},
		{1 << 32, 2, true},
		{1<<32 + 1, 2, true},
		{0x001fffff00000000, 2, true},
	} {
		By(fmt.Sprintf("discarding an unknown frame of length %d with %d payload bytes received, close after STOP_SENDING=%t", tc.length, tc.payloadLen, tc.closeAfterStop))
		frame := quicvarint.Append(nil, 0x21)
		frame = quicvarint.Append(frame, tc.length)
		frame = append(frame, make([]byte, tc.payloadLen)...)

		acked := make(chan struct{})
		var mu sync.Mutex
		var ackOnce sync.Once
		packets := make(map[qlog.PacketNumber]bool)
		trace := http3TraceFunc(func(event qlogwriter.Event) {
			mu.Lock()
			defer mu.Unlock()
			switch packet := event.(type) {
			case qlog.PacketSent:
				for _, frameEvent := range packet.Frames {
					// The raw request stream is the first bidirectional stream.
					if f, ok := frameEvent.Frame.(*qlog.StreamFrame); ok && f.StreamID == 0 &&
						f.Offset+f.Length == int64(len(frame)) {
						packets[packet.Header.PacketNumber] = true
					}
				}
			case qlog.PacketReceived:
				if packet.Header.PacketType != qlog.PacketType1RTT {
					return
				}
				for _, frameEvent := range packet.Frames {
					if ack, ok := frameEvent.Frame.(*qlog.AckFrame); ok {
						for pn := range packets {
							if ack.AcksPacket(pn) {
								ackOnce.Do(func() { close(acked) })
							}
						}
					}
				}
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, serverAddress,
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, SessionTicketsDisabled: true},
			&quic.Config{Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }})
		AssertNil(err)
		defer conn.CloseWithError(0, "")
		h3c := (&http3.Transport{}).NewClientConn(conn)
		stream, err := conn.OpenStream()
		AssertNil(err)
		deadline, _ := ctx.Deadline()
		AssertNil(stream.SetWriteDeadline(deadline))

		// Keep the send side open and withhold any remaining frame payload.
		_, err = stream.Write(frame)
		AssertNil(err)
		select {
		case <-acked:
		case <-ctx.Done():
			Fail("server did not acknowledge the unknown-frame data")
		}

		responseStream, err := h3c.OpenRequestStream(ctx)
		AssertNil(err)
		AssertNil(responseStream.SetDeadline(time.Now().Add(3 * time.Second)))
		req, err := http.NewRequest(http.MethodGet, uri+"/test_file_64", nil)
		AssertNil(err)
		AssertNil(responseStream.SendRequestHeader(req))
		if tc.closeAfterStop {
			select {
			case <-responseStream.Context().Done():
			case <-ctx.Done():
				Fail("server did not finish request RX before local close")
			}
		}
		// A response can finish request RX before our FIN arrives. Close then
		// reports cancellation, while the response remains readable.
		closeErr := responseStream.Close()
		if tc.closeAfterStop {
			AssertNotNil(closeErr, "the delayed close must exercise peer cancellation")
		}
		if closeErr != nil {
			AssertMatchError(context.Cause(responseStream.Context()), &quic.StreamError{
				StreamID: responseStream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError), Remote: true,
			}, "only a clean peer STOP_SENDING may race with request close")
		}
		resp, err := responseStream.ReadResponse()
		AssertNil(err, "server must remain responsive while discarding a large unknown frame")
		AssertHttpStatus(resp, http.StatusOK)
		body, err := io.ReadAll(resp.Body)
		AssertNil(err)
		AssertEqual(64, len(body))
		AssertNil(resp.Body.Close())
		AssertNil(context.Cause(stream.Context()), "unknown frame must not reset the request stream")
	}
}

func Http3GoawayInvalidLengthTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(
		s,
		[]byte{
			0x04, 0x00, 0x07, 0x09,
			0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		},
		http3.ErrCodeFrameError)
}

func Http3GoawayEmptyTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x04, 0x00, 0x07, 0x00}, http3.ErrCodeFrameError)
}

func Http3GoawayTruncatedIdTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x04, 0x00, 0x07, 0x01, 0x40}, http3.ErrCodeFrameError)
}

func Http3GoawayExtraBytesTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x04, 0x00, 0x07, 0x02, 0x00, 0x00}, http3.ErrCodeFrameError)
}

func http3ServerParentSession(udpTuple string) func(string) string {
	udpPattern := regexp.MustCompile(`(?m)^\[(\d+:\d+)\]\[U\] ` + regexp.QuoteMeta(udpTuple) + `[ \t]`)
	return func(output string) string {
		// Follow the transport session IDs from the peer's UDP tuple to the HTTP parent.
		udp := udpPattern.FindStringSubmatch(output)
		if udp == nil {
			return ""
		}
		quicPattern := regexp.MustCompile(`(?m)^\[(\d+:\d+)\]\[Q\] conn \d+ app_wrk \d+ ts ` + udp[1] + `[ \t]`)
		quicSession := quicPattern.FindStringSubmatch(output)
		if quicSession == nil {
			return ""
		}
		parentPattern := regexp.MustCompile(`(?m)^\[\d+:\d+\]\[H3\] app_wrk \d+ hc_index \d+ ts ` +
			quicSession[1] + `[ \t][^\r\n]*(?:\r?\n [^\r\n]*)*`)
		return parentPattern.FindString(output)
	}
}

func Http3GoawayIdTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	sessions := func() string { return vpp.Vppctl("show session verbose 2") }
	for _, tc := range []struct {
		name string
		ids  []uint64
		fail bool
	}{
		{"increase from zero", []uint64{0, 4}, true},
		{"equal", []uint64{4, 4}, false},
		{"decrease", []uint64{64, 4, 0}, false},
		{"increase after decrease", []uint64{64, 4, 8}, true},
		{"64-bit increase", []uint64{1 << 32, 1<<32 + 1}, true},
		{"maximum then decrease", []uint64{1<<62 - 1, 1<<62 - 1, 0}, false},
		{"new connection after zero", []uint64{16}, false},
		{"64-bit decrease", []uint64{1<<62 - 1, 1 << 32}, false},
	} {
		for _, coalesced := range []bool{false, true} {
			By(fmt.Sprintf("%s, coalesced=%t", tc.name, coalesced))
			conn := H3ClientConnect(address)
			defer conn.CloseWithError(0, "")
			control, err := conn.OpenUniStream()
			AssertNil(err)
			_, err = control.Write([]byte{0x00, 0x04, 0x00})
			AssertNil(err)
			var frames []byte
			for i, id := range tc.ids {
				// Exercise nonminimal and 64-bit identifier encodings too.
				frames = append(frames, http3FinFrame(0x07, quicvarint.AppendWithLen(nil, id, 8))...)
				if !coalesced {
					_, err = control.Write(frames)
					AssertNil(err)
					frames = nil
					if !tc.fail || i != len(tc.ids)-1 {
						http3StreamTypeCheckRequest(conn)
					}
				}
			}
			if coalesced {
				_, err = control.Write(frames)
				AssertNil(err)
			}
			if tc.fail {
				select {
				case <-conn.Context().Done():
					expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeIDError), Remote: true}
					AssertMatchError(context.Cause(conn.Context()), &expected)
				case <-time.After(3 * time.Second):
					Fail("increasing GOAWAY identifier did not close the connection")
				}
			} else {
				http3StreamTypeCheckRequest(conn)
				AssertNil(context.Cause(conn.Context()), "non-increasing GOAWAY must keep the connection usable")
				peer := net.JoinHostPort(s.HostAddr(), strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port))
				want := fmt.Sprintf(`(?m)^ peer_goaway_id: %d\r?$`, tc.ids[len(tc.ids)-1])
				Eventually(sessions, defaultHttpTimeout, 100*time.Millisecond).
					Should(WithTransform(http3ServerParentSession(address+"->"+peer), MatchRegexp(want)))
			}
			AssertNil(conn.CloseWithError(0, ""))
		}
	}
	checkCleanup()
}

func Http3ClientGoawayIdTest(s *Http3Suite) {
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	listener, err := quic.ListenAddr(net.JoinHostPort(s.HostAddr(), "0"),
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	AssertNil(err)
	defer listener.Close()
	vpp := s.Containers.Vpp.VppInstance
	received := func() int {
		return HttpStatTotal(vpp.Vppctl("show http stats version 3"), "goaway frames received")
	}
	for _, tc := range []struct {
		name string
		ids  []uint64
		fail bool
	}{
		{"increase", []uint64{4, 8}, true},
		{"equal", []uint64{4, 4}, false},
		{"decrease", []uint64{64, 16, 4}, false},
		{"increase after decrease", []uint64{64, 4, 8}, true},
		{"64-bit increase", []uint64{1 << 32, 1<<32 + 4}, true},
		{"maximum then decrease", []uint64{1<<62 - 4, 1<<62 - 4, 4}, false},
		{"new connection", []uint64{16}, false},
	} {
		By(tc.name)
		before := received()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(done)
			conn, err := listener.Accept(ctx)
			AssertNil(err)
			defer conn.CloseWithError(0, "")
			stream, err := conn.AcceptStream(ctx)
			AssertNil(err)
			deadline, _ := ctx.Deadline()
			AssertNil(stream.SetReadDeadline(deadline))
			_, err = io.Copy(io.Discard, stream)
			AssertNil(err)
			control, err := conn.OpenUniStream()
			AssertNil(err)
			frames := []byte{0x00, 0x04, 0x00}
			for _, id := range tc.ids {
				frames = append(frames, http3FinFrame(0x07, quicvarint.Append(nil, id))...)
			}
			_, err = control.Write(frames)
			AssertNil(err)
			if !tc.fail {
				// The response can complete the CLI request and close the connection.
				// Wait for the GOAWAY frames on the separate control stream first.
				Eventually(ctx, received, 3*time.Second, 50*time.Millisecond).Should(Equal(before + len(tc.ids)))
				_, err = stream.Write(http3FinFrame(0x01, []byte{0, 0, 0xd9})) // 200
				// A client can choose to close after receiving GOAWAY.
				if err == nil {
					_ = stream.Close()
				}
			}
			select {
			case <-conn.Context().Done():
				expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeIDError), Remote: true}
				if tc.fail {
					AssertMatchError(context.Cause(conn.Context()), &expected)
				} else {
					appErr, ok := context.Cause(conn.Context()).(*quic.ApplicationError)
					AssertEqual(true, ok, "expected graceful application close")
					AssertEqual(true, appErr.Remote)
					AssertEqual(true, appErr.ErrorCode == 0 || appErr.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeNoError))
				}
			case <-ctx.Done():
				Fail("VPP client did not finish GOAWAY handling")
			}
		}()
		Log(vpp.Vppctl("http client http3 timeout 4 uri https://" + listener.Addr().String() + "/"))
		<-done
		expected := len(tc.ids)
		if tc.fail {
			expected--
		}
		AssertEqual(expected, received()-before, "accepted GOAWAY frames on this connection")
	}
}

func Http3PushControlFrameErrorsTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	type testCase struct {
		name    string
		frames  []byte
		code    http3.ErrCode
		request bool
	}
	var cases []testCase
	for _, frameType := range []uint64{0x03, 0x0d} {
		for _, payload := range [][]byte{nil, {0x40}, {0x80, 0x00, 0x00}, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, {0x00, 0x00}, make([]byte, 9)} {
			cases = append(cases, testCase{
				name:   fmt.Sprintf("malformed frame 0x%x payload %x", frameType, payload),
				frames: http3FinFrame(frameType, payload), code: http3.ErrCodeFrameError,
			})
		}
		cases = append(cases, testCase{
			name:   fmt.Sprintf("frame 0x%x on request stream", frameType),
			frames: http3FinFrame(frameType, []byte{0}), code: http3.ErrCodeFrameUnexpected, request: true,
		})
	}
	for _, id := range []uint64{0, 63, 64, 16384, 1 << 32, 1<<62 - 1} {
		cases = append(cases, testCase{
			name:   fmt.Sprintf("cancel unpromised push %d", id),
			frames: http3FinFrame(0x03, quicvarint.Append(nil, id)), code: http3.ErrCodeIDError,
		})
	}
	for _, limit := range []uint64{1, 1 << 32, 1<<62 - 1} {
		cases = append(cases, testCase{
			name: fmt.Sprintf("decreasing MAX_PUSH_ID from %d", limit),
			frames: append(http3FinFrame(0x0d, quicvarint.Append(nil, limit)),
				http3FinFrame(0x0d, quicvarint.Append(nil, limit-1))...), code: http3.ErrCodeIDError,
		})
	}
	cases = append(cases, testCase{
		name:   "cancel unpromised push after MAX_PUSH_ID",
		frames: append(http3FinFrame(0x0d, []byte{0}), http3FinFrame(0x03, []byte{0})...), code: http3.ErrCodeIDError,
	})
	for _, tc := range cases {
		By(tc.name)
		conn := H3ClientConnect(address)
		defer conn.CloseWithError(0, "")
		control, err := conn.OpenUniStream()
		AssertNil(err)
		if tc.request {
			_, err = control.Write([]byte{0x00, 0x04, 0x00})
			AssertNil(err)
			stream, err := conn.OpenStream()
			AssertNil(err)
			_, err = stream.Write(tc.frames)
			AssertNil(err)
		} else {
			_, err = control.Write(append([]byte{0x00, 0x04, 0x00}, tc.frames...))
			AssertNil(err)
		}
		select {
		case <-conn.Context().Done():
			expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(tc.code), Remote: true}
			AssertMatchError(context.Cause(conn.Context()), &expected)
		case <-time.After(3 * time.Second):
			Fail("push control frame did not produce the expected connection error")
		}
		AssertNil(conn.CloseWithError(0, ""))
	}
	checkCleanup()
}

func Http3MaxPushIdTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	// A new connection starts without a push limit, independently of previous connections.
	for range 2 {
		conn := H3ClientConnect(address)
		defer conn.CloseWithError(0, "")
		control, err := conn.OpenUniStream()
		AssertNil(err)
		_, err = control.Write([]byte{0x00, 0x04, 0x00})
		AssertNil(err)
		for _, id := range []uint64{0, 0, 63, 64, 16383, 16384, 1 << 30, 1 << 32, 1<<62 - 1} {
			for _, length := range []int{1, 2, 4, 8} {
				if length < quicvarint.Len(id) {
					continue
				}
				By(fmt.Sprintf("MAX_PUSH_ID %d encoded in %d bytes", id, length))
				_, err = control.Write(http3FinFrame(0x0d, quicvarint.AppendWithLen(nil, id, length)))
				AssertNil(err)
				http3StreamTypeCheckRequest(conn)
			}
		}
		AssertNil(conn.CloseWithError(0, ""))
	}
	checkCleanup()
}

func Http3ClientPushControlFramesTest(s *Http3Suite) {
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	address := s.HostAddr() + ":" + s.Ports.Port1
	listener, err := quic.ListenAddr(address,
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	AssertNil(err)
	defer listener.Close()
	for _, tc := range []struct {
		name  string
		frame []byte
		code  http3.ErrCode
	}{
		{"MAX_PUSH_ID", http3FinFrame(0x0d, []byte{0}), http3.ErrCodeFrameUnexpected},
		{"empty MAX_PUSH_ID", http3FinFrame(0x0d, nil), http3.ErrCodeFrameUnexpected},
		{"ungranted CANCEL_PUSH", http3FinFrame(0x03, []byte{0}), http3.ErrCodeIDError},
		{"empty CANCEL_PUSH", http3FinFrame(0x03, nil), http3.ErrCodeFrameError},
		{"truncated CANCEL_PUSH", http3FinFrame(0x03, []byte{0x40}), http3.ErrCodeFrameError},
		{"CANCEL_PUSH with extra bytes", http3FinFrame(0x03, []byte{0, 0}), http3.ErrCodeFrameError},
	} {
		By(tc.name)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(done)
			conn, err := listener.Accept(ctx)
			AssertNil(err)
			defer conn.CloseWithError(0, "")
			stream, err := conn.AcceptStream(ctx)
			AssertNil(err)
			deadline, _ := ctx.Deadline()
			AssertNil(stream.SetReadDeadline(deadline))
			reader := quicvarint.NewReader(stream)
			frameType, err := quicvarint.Read(reader)
			AssertNil(err)
			AssertEqual(uint64(0x01), frameType)
			length, err := quicvarint.Read(reader)
			AssertNil(err)
			_, err = io.CopyN(io.Discard, stream, int64(length))
			AssertNil(err)
			control, err := conn.OpenUniStream()
			AssertNil(err)
			_, err = control.Write(append([]byte{0x00, 0x04, 0x00}, tc.frame...))
			AssertNil(err)
			select {
			case <-conn.Context().Done():
				expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(tc.code), Remote: true}
				AssertMatchError(context.Cause(conn.Context()), &expected)
			case <-ctx.Done():
				Fail("client did not reject push control frame")
			}
		}()
		o := s.Containers.Vpp.VppInstance.Vppctl("http client http3 timeout 5 uri https://" + address + "/")
		Log(o)
		<-done
		AssertContains(o, "transport closed")
	}
}

func Http3SecondSettingsFrameTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x04, 0x00, 0x04, 0x00}, http3.ErrCodeFrameUnexpected)
}

func Http3ReservedSettingsTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x04, 0x02, 0x04, 0x00}, http3.ErrCodeSettingsError)
}

func Http3MissingSettingsTest(s *Http3Suite) {
	http3SendCtrlExpectConnError(s, []byte{0x0D, 0x01, 0x04}, http3.ErrCodeMissingSettings)
}

func Http3QpackDecompressionFailedTest(s *Http3Suite) {
	http3SendReqExpectConnError(
		s,
		[]byte{
			0x01, 0x12, 0x00, 0x00, 0xd1, 0xd7, 0x50, 0x09,
			0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30, 0x2e,
			0x31, 0xc1, 0xff, 0x24,
		},
		http3.ErrCodeQPACKDecompressionFailed)
}

func Http3RejectClientPushPromiseTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + address))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)

	// Reuse a valid static-only GET field section for the promised request.
	headers := bytes.NewReader(http3FinHeaders(http.MethodGet, "/test_file_64", ""))
	_, err := quicvarint.Read(headers)
	AssertNil(err)
	_, err = quicvarint.Read(headers)
	AssertNil(err)
	promise := make([]byte, 1+headers.Len()) // push ID 0, then the field section
	_, err = io.ReadFull(headers, promise[1:])
	AssertNil(err)

	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"original h3spec frame", http3FinFrame(0x05, []byte{0})},
		{"valid promised request", http3FinFrame(0x05, promise)},
		{"missing payload", []byte{0x05, 0x01}},
	} {
		for _, afterHeaders := range []bool{false, true} {
			for _, fin := range []bool{false, true} {
				By(fmt.Sprintf("%s, after HEADERS=%t, FIN=%t", tc.name, afterHeaders, fin))
				conn := H3ClientConnect(address)
				defer conn.CloseWithError(0, "")
				control, err := conn.OpenUniStream()
				AssertNil(err)
				_, err = control.Write([]byte{0x00, 0x04, 0x00})
				AssertNil(err)
				stream, err := conn.OpenStream()
				AssertNil(err)
				data := append([]byte(nil), tc.frame...)
				if afterHeaders {
					// Leave the POST body incomplete so VPP keeps reading frames.
					data = append(http3FinHeaders(http.MethodPost, "/test_file_64", "1"), data...)
				}
				_, err = stream.Write(data)
				AssertNil(err)
				if fin {
					AssertNil(stream.Close())
				}
				select {
				case <-conn.Context().Done():
					expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameUnexpected), Remote: true}
					AssertMatchError(context.Cause(conn.Context()), &expected)
				case <-time.After(3 * time.Second):
					Fail("client PUSH_PROMISE did not close the connection")
				}
				AssertNil(conn.CloseWithError(0, ""))
			}
		}
	}
	checkCleanup()
}

func Http3ClientOpenPushStreamTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	conn := H3ClientConnect(serverAddress)
	stream, err := conn.OpenUniStream()
	AssertNil(err)
	stream.Write([]byte{0x01, 0x01})
	select {
	case <-conn.Context().Done():
		err := context.Cause(conn.Context())
		Log(err)
		expectedErr := quic.ApplicationError{
			ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeStreamCreationError),
			Remote:    true,
		}
		AssertMatchError(err, &expectedErr, "expected connection error H3_STREAM_CREATION_ERROR")
	case <-time.After(time.Second):
		AssertNotNil(nil, "timeout")
	}
}

func Http3SecondCtrlStreamTest(s *Http3Suite) {
	http3SecondUniStreamExpectConnError(s, 0x00)
}

func Http3SecondQpackDecoderStreamTest(s *Http3Suite) {
	http3SecondUniStreamExpectConnError(s, 0x03)
}

func Http3SecondQpackEncoderStreamTest(s *Http3Suite) {
	http3SecondUniStreamExpectConnError(s, 0x02)
}

func http3StreamTypeCheckRequest(conn *quic.Conn) {
	stream, err := conn.OpenStream()
	AssertNil(err)
	defer stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	ctx, cancel := context.WithTimeout(stream.Context(), defaultHttpTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	AssertNil(stream.SetDeadline(deadline))
	_, err = stream.Write(http3FinHeaders(http.MethodGet, "/test_file_64", ""))
	AssertNil(err)
	// The request send side stays open so the peer can stop it while replying.
	http3FinReadResponse(stream, 64)
	<-ctx.Done()
	AssertMatchError(context.Cause(ctx), &quic.StreamError{
		StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError), Remote: true,
	}, "expected STOP_SENDING with H3_NO_ERROR for the open probe request")
}

func Http3FragmentedStreamTypeTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	for _, streamType := range []uint64{0x00, 0x02, 0x03, 0x1234} {
		for _, length := range []int{2, 4, 8} {
			By(fmt.Sprintf("stream type 0x%x encoded in %d bytes", streamType, length))
			conn := H3ClientConnect(serverAddress)
			defer conn.CloseWithError(0, "")
			stream, err := conn.OpenUniStream()
			AssertNil(err)
			encoded := quicvarint.AppendWithLen(nil, streamType, length)
			for i := range encoded {
				_, err = stream.Write(encoded[i : i+1])
				AssertNil(err)
				if i == len(encoded)-1 && streamType == 0x00 {
					_, err = stream.Write([]byte{0x04, 0x00})
					AssertNil(err)
				}
				// Complete a request before sending the next byte, so each
				// incomplete prefix reaches VPP separately.
				http3StreamTypeCheckRequest(conn)
			}
			if streamType != 0x1234 {
				duplicate, err := conn.OpenUniStream()
				AssertNil(err)
				_, err = duplicate.Write(quicvarint.Append(nil, streamType))
				AssertNil(err)
				select {
				case <-conn.Context().Done():
					expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeStreamCreationError), Remote: true}
					AssertMatchError(context.Cause(conn.Context()), &expected)
				case <-time.After(3 * time.Second):
					Fail("completed stream type was not registered")
				}
			}
			AssertNil(conn.CloseWithError(0, ""))
		}
	}
	checkCleanup()
}

func Http3IncompleteStreamTypeCloseTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	for _, prefix := range [][]byte{nil, {0x40}, {0x80, 0x00, 0x00}, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, {0x21}} {
		for _, reset := range []bool{false, true} {
			By(fmt.Sprintf("closing stream type prefix %x, reset=%t", prefix, reset))
			conn := H3ClientConnect(serverAddress)
			defer conn.CloseWithError(0, "")
			control, err := conn.OpenUniStream()
			AssertNil(err)
			_, err = control.Write([]byte{0x00, 0x04, 0x00})
			AssertNil(err)
			stream, err := conn.OpenUniStream()
			AssertNil(err)
			if len(prefix) != 0 {
				_, err = stream.Write(prefix)
				AssertNil(err)
				http3StreamTypeCheckRequest(conn)
			}
			if reset {
				stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			} else {
				AssertNil(stream.Close())
			}
			http3StreamTypeCheckRequest(conn)
			AssertNil(context.Cause(conn.Context()), "closing a noncritical stream must not close the connection")
			AssertNil(conn.CloseWithError(0, ""))
		}
	}
	checkCleanup()
}

func Http3CriticalStreamFinTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	for _, tc := range []struct {
		name       string
		streamType uint64
		streamName string
		payload    []byte
	}{
		{"control", 0x00, "ctrl", []byte{0x04, 0x00}},
		{"encoder", 0x02, "encoder", nil},
		{"decoder", 0x03, "decoder", nil},
		{"partial encoder instruction", 0x02, "encoder", []byte{0x3f}},
	} {
		for _, mode := range []string{"type and FIN", "known type", "fragmented type and FIN"} {
			By(tc.name + ": " + mode)
			conn := H3ClientConnect(serverAddress)
			defer conn.CloseWithError(0, "")
			if tc.streamType != 0x00 {
				control, err := conn.OpenUniStream()
				AssertNil(err)
				_, err = control.Write([]byte{0x00, 0x04, 0x00})
				AssertNil(err)
			}
			stream, err := conn.OpenUniStream()
			AssertNil(err)
			encoded := quicvarint.Append(nil, tc.streamType)
			if mode == "fragmented type and FIN" {
				encoded = quicvarint.AppendWithLen(nil, tc.streamType, 8)
				_, err = stream.Write(encoded[:7])
				AssertNil(err)
				// Ensure VPP has seen an incomplete type before its last byte and FIN.
				http3StreamTypeCheckRequest(conn)
				encoded = encoded[7:]
			}
			_, err = stream.Write(append(encoded, tc.payload...))
			AssertNil(err)
			if mode == "known type" {
				http3WaitPeerStream(vpp, tc.streamName)
			}
			AssertNil(stream.Close())
			select {
			case <-conn.Context().Done():
				expected := quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeClosedCriticalStream), Remote: true}
				AssertMatchError(context.Cause(conn.Context()), &expected)
			case <-time.After(3 * time.Second):
				Fail("FIN on a critical stream did not close the connection")
			}
			AssertNil(conn.CloseWithError(0, ""))
		}
	}
	checkCleanup()
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(12, HttpStatTotal(stats, "critical streams closed unexpectedly"), stats)
	AssertEqual(0, HttpStatTotal(stats, "duplicate critical streams"), stats)
	AssertEqual(12, HttpStatTotal(stats, "connection close errors sent"), stats)
	AssertEqual(12, HttpStatTotal(stats, "close sent CLOSED_CRITICAL_STREAM"), stats)
}

func http3WaitPeerStream(vpp *VppInstance, streamName string) {
	EventuallyWithOffset(1, func() string {
		return vpp.Vppctl("show session verbose 2")
	}, defaultHttpTimeout, 100*time.Millisecond).Should(ContainSubstring("peer_" + streamName + "_stream hc_index"))
}

func http3SecondUniStreamExpectConnError(s *Http3Suite, streamType byte) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	stream1, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = stream1.Write([]byte{streamType})
	AssertNil(err)
	stream2, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = stream2.Write([]byte{streamType})
	AssertNil(err)
	select {
	case <-conn.Context().Done():
		err := context.Cause(conn.Context())
		Log(err)
		expectedErr := quic.ApplicationError{
			ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeStreamCreationError),
			Remote:    true,
		}
		AssertMatchError(err, &expectedErr, "expected connection error H3_STREAM_CREATION_ERROR")
	case <-time.After(time.Second):
		AssertNotNil(nil, "timeout")
	}
	checkCleanup()
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(1, HttpStatTotal(stats, "duplicate critical streams"), stats)
	AssertEqual(0, HttpStatTotal(stats, "critical streams closed unexpectedly"), stats)
}

func Http3CtrlStreamClosedTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps no-zc h3 uri https://" + serverAddress))

	conn := H3ClientConnect(serverAddress)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = stream.Write([]byte{0x00})
	AssertNil(err)
	http3WaitPeerStream(vpp, "ctrl")
	stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))
	select {
	case <-conn.Context().Done():
		err := context.Cause(conn.Context())
		Log(err)
		expectedErr := quic.ApplicationError{
			ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeClosedCriticalStream),
			Remote:    true,
		}
		AssertMatchError(err, &expectedErr, "expected connection error H3_CLOSED_CRITICAL_STREAM")
	case <-time.After(defaultHttpTimeout):
		Fail("reset of the control stream did not close the connection")
	}
}

func Http3TsFifoMemPressureMWTest(s *Http3Suite) {
	var httpConfig Stanza
	httpConfig.NewStanza("http").Append("first-segment-size 4m").Append("add-segment-size 4m").Close()
	s.CpusPerVppContainer = 2

	s.SetupTest(httpConfig)
	vpp := s.Containers.Vpp.VppInstance
	vpp.Container.Exec(false, "mkdir -p "+wwwRootPath)
	serverAddress := "https://" + s.VppAddr() + ":" + s.Ports.Port1
	resourceName := "/test_file_10M"
	url := serverAddress + resourceName

	fileName := wwwRootPath + resourceName
	Log(vpp.Container.Exec(false, "fallocate -l 10MB "+fileName))
	Log(vpp.Container.Exec(false, "ls -la "+fileName))
	Log(vpp.Vppctl("http static server http3 cache-size 128m www-root " + wwwRootPath + " uri " + serverAddress))

	s.Containers.Curl.ExtraRunningArgs = fmt.Sprintf("/usr/bin/slow_reader_h3.sh %s 1M 15", url)
	s.Containers.Curl.Run()
	Log(vpp.Vppctl("show session"))
	stdout, _ := s.Containers.Curl.GetOutput()
	Log(stdout)
}

func Http3ServerMemLeakTest(s *Http3Suite) {
	s.SkipUnlessLeakCheck()

	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	vpp.Vppctl("http cli server http3-enabled uri https://" + serverAddress)
	target := fmt.Sprintf("https://%s/show/version", serverAddress)

	/* no goVPP less noise */
	vpp.Disconnect()

	/* warmup requests (FIB, pools) */
	args := fmt.Sprintf("-k --max-time 10 --noproxy '*' --http3-only -z %s %s %s %s", target, target, target, target)
	_, log := RunCurlContainer(s.Containers.Curl, args)
	AssertContains(log, "HTTP/3 200")
	for range 10 {
		time.Sleep(time.Second * 1)
		AssertNil(s.Containers.Curl.Start())
	}

	/* let's give it some time to clean up sessions, so pool elements can be reused and we have less noise */
	time.Sleep(time.Second * 15)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	for range 10 {
		time.Sleep(time.Second * 1)
		AssertNil(s.Containers.Curl.Start())
	}

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 15)

	traces2, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)
}

func Http3ClientMemLeakTest(s *Http3Suite) {
	s.SkipUnlessLeakCheck()

	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1

	s.StartNginx()

	uri := "https://" + serverAddress + "/64B"

	/* no goVPP less noise */
	vpp.Disconnect()

	/* warmup requests (FIB, pools) */
	cmd := fmt.Sprintf("http client verbose http3 uri %s", uri)
	o := vpp.Vppctl(cmd)
	AssertContains(o, "HTTP/3 200 OK")

	/* let's give it some time to clean up sessions, so pool elements can be reused and we have less noise */
	time.Sleep(time.Second * 15)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	o = vpp.Vppctl(cmd)
	AssertContains(o, "HTTP/3 200 OK")

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 15)

	traces2, err := vpp.GetMemoryTrace()
	Log(vpp.Vppctl("show http"))
	Log(vpp.Vppctl("show quic"))
	Log(vpp.Vppctl("show quic crypto context"))
	Log(vpp.Vppctl("show session verbose 2"))
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)
}

func Http3PseudoHeadersTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps uri https://" + address + " h3 no-zc"))
	conn := H3ClientConnect(address)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0, 4, 0})
	AssertNil(err)
	encode := func(fields []hpack.HeaderField) []byte {
		out := []qpack.HeaderField{}
		for _, f := range fields {
			out = append(out, qpack.HeaderField{Name: f.Name, Value: f.Value})
		}
		return http3EarlyHeaders(out)
	}
	healthyFields := []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: address}, {Name: ":path", Value: "/test_file_64"}}
	for _, tc := range pseudoHeaderCases(address) {
		By(tc.name)
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(3 * time.Second)))
		_, err = stream.Write(encode(tc.fields))
		AssertNil(err)
		if tc.status != 0 {
			http3CloseRequest(stream, http3.ErrCodeNoError)
		}
		healthy, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(healthy.SetDeadline(time.Now().Add(3 * time.Second)))
		_, err = healthy.Write(encode(healthyFields))
		AssertNil(err)
		http3CloseRequest(healthy, http3.ErrCodeNoError)
		if tc.status == 0 {
			_, err = stream.Read([]byte{0})
			AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
		} else {
			http3ReadEarlyResponse(stream, strconv.Itoa(tc.status))
		}
		AssertNotEmpty(http3ReadEarlyResponse(healthy, "200"))
		AssertNil(context.Cause(conn.Context()))
	}
}

func Http3ResponsePseudoHeadersTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	listener, err := quic.ListenAddr(net.JoinHostPort(s.HostAddr(), s.Ports.Port1), &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	AssertNil(err)
	defer listener.Close()
	for _, tc := range pseudoResponseCases() {
		By(tc.name)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		done := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(done)
			conn, err := listener.Accept(ctx)
			AssertNil(err)
			defer conn.CloseWithError(0, "")
			control, err := conn.OpenUniStream()
			AssertNil(err)
			_, err = control.Write([]byte{0, 4, 0})
			AssertNil(err)
			stream, err := conn.AcceptStream(ctx)
			AssertNil(err)
			deadline, _ := ctx.Deadline()
			AssertNil(stream.SetDeadline(deadline))
			reader := quicvarint.NewReader(stream)
			frame, err := quicvarint.Read(reader)
			AssertNil(err)
			AssertEqual(uint64(1), frame)
			length, err := quicvarint.Read(reader)
			AssertNil(err)
			_, err = io.CopyN(io.Discard, stream, int64(length))
			AssertNil(err)
			fields := []qpack.HeaderField{}
			for _, f := range tc.fields {
				fields = append(fields, qpack.HeaderField{Name: f.Name, Value: f.Value})
			}
			_, err = stream.Write(http3EarlyHeaders(fields))
			AssertNil(err)
			select {
			case <-stream.Context().Done():
				AssertMatchError(context.Cause(stream.Context()), &quic.StreamError{StreamID: stream.StreamID(), ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
			case <-ctx.Done():
				Fail("expected H3_MESSAGE_ERROR receive cancellation")
			}
		}()
		Log(vpp.Vppctl("http client http3 verbose timeout 1 uri https://" + listener.Addr().String() + "/"))
		<-done
		cancel()
	}
	stats := vpp.Vppctl("show http stats version 3")
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "responses received"), stats)
}
