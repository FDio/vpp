package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/sync/errgroup"

	"github.com/onsi/gomega/ghttp"
	"github.com/onsi/gomega/gmeasure"
	"github.com/onsi/gomega/types"
	"github.com/quic-go/quic-go/http3"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func init() {
	RegisterVethsSuite("VethsSuiteHttp1", HttpCliTest, HttpCliConnectErrorTest, HttpCliConnectNoRouteTest,
		HttpCliListenTcpPortInUseTest, HttpCliTlsTest, HttpCliEchoTest, HttpExpectContinueEndToEndTest)
	RegisterSoloVethTests(HttpClientGetMemLeakTest)
	RegisterHttp1Suite("Http1Suite", HeaderServerTest, HttpPersistentConnectionTest, Http1PeerCloseTest, HttpPipeliningTest,
		HttpPipeliningPendingReplyTest, Http10ResponseFramingTest,
		HttpMethodsTest, HttpMethodsFragmentedTest, HttpHeadResponseFramingTest, HttpCliOptionsStreamTest,
		HttpCliHeadStreamCleanupTest,
		HttpHeadContentLengthTest,
		HttpCliMethodNotAllowedTest, HttpAbsoluteFormUriTest, HttpCliBadRequestTest,
		HttpInvalidRequestLineTest, HttpIncrementalRequestLineTest, HttpFragmentedH2PrefaceTest, HttpMethodNotImplementedTest, HttpInvalidHeadersTest, HttpMissingHostHeaderTest,
		HttpContentLengthTest, HttpVersionNotSupportedTest, HttpInvalidContentLengthTest, HttpInvalidTargetSyntaxTest, HttpUriDecodeTest,
		HttpHeadersTest, HttpRequestLineTest, HttpIgnoreH2UpgradeTest, HttpInvalidAuthorityFormUriTest, HttpConnectUdpDraft03TargetTest,
		HttpHeaderErrorConnectionDropTest, HttpContentLengthLongerBodyTest, HttpFragmentedHeadersTest,
		HttpHeaderListSizeLimitTest, HttpOversizedHeaderNameTest)
	RegisterHttp1Suite("Http1SuiteClient", HttpMethodsClientTest, HttpHeadClientReuseTest, HttpClientPeerCloseTest, HttpInterimResponsesTest,
		HttpClientTest, HttpClientErrRespTest, HttpClientPostFormTest, HttpClientPostFormPtrTest,
		HttpClientGet128kbResponseTest, HttpClientGetResponseBodyTest, HttpClientGetTlsNoRespBodyTest, HttpClientPostFileTest, HttpClientPostFilePtrTest,
		HttpClientEmptyContentLengthResponseTest, HttpClientContentLengthOverrunTest, HttpClientDuplicateHeadersTest,
		HttpClientGetTimeout, HttpClientGetRepeatTest, HttpClientPostRepeatTest,
		HttpClientInvalidHeaderNameTest, HttpClientBodySizeTest, HttpClientResponseLengthOverflowTest,
		HttpClientNoPrintTest, HttpClientChunkedDownloadTest, HttpClientChunkedBodyTest, HttpClientChunkedRedirectTest, HttpClientPeerCloseRedirectTest,
		HttpClientPutStreamingTest, HttpClientPostRejectedTest,
		HttpClientRedirect302Test, HttpClientRedirect308Test, HttpClientRedirectRegisteredNameTest, HttpClientRedirectLimitTest, HttpClientRedirectGetMemLeakTest,
		HttpClientRedirectPostMemLeakTest, HttpClientFragmentedHeadersTest, HttpClientHostHeaderTest)
	RegisterHttp1Suite("Http1SuiteStreaming", HttpCliSmallRxFifoReplyTest, HttpCliFragmentedReplyTest,
		Http1ExpectContinueClientTest, Http1ExpectContinueClientRxFifoTest, Http1ExpectContinueClientShutdownTest,
		Http1ExpectContinueServerTest, Http1ExpectContinueServerLifecycleTest,
		HttpCliClientGetBodyTest, HttpCliClientGetBodyPtrTest,
		HttpCliClientPostBodyTest, HttpCliClientPostBodyPtrTest,
		HttpCliClientPutBodyTest, HttpCliClientPutBodyPtrTest,
		HttpCliClientEmptyBodyTest, HttpCliClientNoHeadersTest,
		HttpCliClientHeadersTest, HttpCliClientLargeHeadersRejectedTest, HttpCliServerEchoTest,
		HttpCliClientStreamGetTest, HttpCliClientStreamPostTest, HttpCliClientStreamPutTest, HttpCliClientStreamTlsTest,
		HttpCliClientStreamEmptyTest, HttpCliClientStreamDrainTest, HttpCliClientStreamCloseTest,
		HttpCliClientStreamEarlyResponseTest, HttpCliClientEarlyResponseFinTest, HttpCliClientInterimUploadTest,
		HttpCliClientStreamWireTest,
		HttpCliClientChunkedTest, HttpCliClientChunkedFragmentedTest, HttpCliClientChunkedTrailersTest,
		HttpCliClientChunkedBackpressureTest, HttpCliClientChunkedHalfCloseTest,
		HttpCliClientChunkedBadFramingTest, HttpCliClientChunkedHeadersTest,
		HttpCliClientChunkedTlsTest, HttpCliClientChunkedEarlyResponseTest,
		HttpCliServerStreamTest, HttpCliServerStreamCloseTest, HttpCliServerStreamDrainTest,
		HttpCliServerStreamBackpressureTest, HttpCliServerStreamTlsTest,
		HttpCliServerChunkedTest, HttpCliServerChunkedFragmentedTest, HttpCliServerChunkedTrailersTest,
		HttpCliServerChunkedBackpressureTest, HttpCliServerChunkedHalfCloseTest, HttpCliServerChunkedLargeFifoTest,
		HttpCliServerChunkedBadFramingTest, HttpCliServerChunkedHeadersTest,
		HttpCliServerChunkedResetBeforeAcceptTest,
		HttpCliServerChunkedEarlyReplyTest, HttpCliServerChunkedCliTest, HttpCliServerChunkedTlsTest,
		HttpCliServerChunkedCurlUploadTest, HttpCliServerChunkedCurlDownloadTest,
		Http1StreamingInteropTest, Http1ServerStreamingInteropTest)
	RegisterHttp1Suite("Http1SuiteLifecycle", HttpConnTimeoutTest, HttpTimerSessionDisable, HttpSendGetAndCloseTest,
		HttpGetTpsTest, HttpPostTpsTest, HttpGetTpsInterruptModeTest, HttpPostTpsInterruptModeTest,
		HttpPostTpsTlsTest, HttpGetTpsTlsTest, HttpTpsTest,
		HttpClientPartialResponseFinTest,
		HttpPartialRequestPeerResetTest, HttpPartialRequestPeerFinTest, HttpPartialRequestListenerRemovedTest,
		HttpIncompleteHeadersFullFifoTest, HttpClientIncompleteHeadersFullFifoTest,
		HttpIncompleteHeadersTimeoutTest, HttpRejectedRequestDrainTimeoutTest,
		HttpReplyAfterPeerFinTest, HttpsReplyAfterPeerFinTest, HttpDelayedReplyAfterPeerFinTest,
		HttpHeldReplyCleanupTest, HttpHeldReplyDetachTest)
	var headerLimitConfig Stanza
	headerLimitConfig.NewStanza("http").NewStanza("http1").Append("max-header-list-size 128").Close().Close()
	SetHttp1TestStartupConfig(headerLimitConfig, HttpHeaderListSizeLimitTest)
	var largeHeaderLimitConfig Stanza
	largeHeaderLimitConfig.NewStanza("http").NewStanza("http1").Append("max-header-list-size 131072").Close().Close()
	SetHttp1TestStartupConfig(largeHeaderLimitConfig, HttpOversizedHeaderNameTest)
	var invalidHeaderConfig Stanza
	invalidHeaderConfig.NewStanza("tcp").Append("finwait2-time 5").Close()
	SetHttp1TestStartupConfig(invalidHeaderConfig, HttpClientInvalidHeaderNameTest)
	var rejectedRequestConfig Stanza
	rejectedRequestConfig.NewStanza("tcp").Append("finwait2-time 8").Close()
	SetHttp1TestStartupConfig(rejectedRequestConfig, HttpRejectedRequestDrainTimeoutTest)
	var replyDrainConfig Stanza
	replyDrainConfig.NewStanza("tcp").Append(fmt.Sprintf("closewait-time %d", httpReplyCloseWait/time.Second)).
		Append("lastack-time 4").Close()
	SetHttp1TestStartupConfig(replyDrainConfig, HttpReplyAfterPeerFinTest, HttpsReplyAfterPeerFinTest)
	var delayedReplyConfig Stanza
	delayedReplyConfig.NewStanza("tcp").Append("closewait-time 10").Close()
	SetHttp1TestStartupConfig(delayedReplyConfig, HttpDelayedReplyAfterPeerFinTest)
	var timeWaitConfig Stanza
	timeWaitConfig.NewStanza("tcp").Append("timewait-time 5").Close()
	SetHttp1TestStartupConfig(timeWaitConfig, HttpCliHeadStreamCleanupTest, HttpPartialRequestListenerRemovedTest, HttpTpsTest)
	RegisterHttp1SoloTests(HttpClientPostMemLeakTest, HttpInvalidClientRequestMemLeakTest, HttpTpsMemLeakTest)
	RegisterHttp1MWTests(HttpClientGetRepeatMWTest, HttpClientPtrGetRepeatMWTest, HttpTsFifoMemPressureMWTest)
	RegisterNoTopo6SoloTests(HttpClientGetResponseBody6Test, HttpClientGetTlsResponseBody6Test)
}

const wwwRootPath = "/tmp/www_root"
const defaultHttpTimeout = time.Second * 10
const httpReplyCloseWait = 6 * time.Second

const (
	httpExpectQuiet = 40 * time.Millisecond
	httpExpectReply = "expect-continue-complete"
)

type httpExpectClientCase struct {
	name, options, action string
	tls, fragmented       bool
	finalStatus           string
}

func httpExpectClientCases() []httpExpectClientCase {
	return []httpExpectClientCase{
		{name: "inline", action: "continue"},
		{name: "immediate continue", action: "immediate", options: "use-ptr"},
		{name: "pointer over TLS", action: "continue", options: "use-ptr", tls: true, fragmented: true},
		{name: "streamed upload after fragmented 100", action: "continue", options: "stream", fragmented: true},
		{name: "producer EOF after drain", action: "continue", options: "stream eof-after-drain"},
		{name: "fallback without interim response", action: "fallback", options: "use-ptr"},
		{name: "final rejection before continue", action: "reject", options: "use-ptr"},
		{name: "final rejection with a pending producer", action: "reject", options: "stream"},
		{name: "final success before continue", action: "reject", finalStatus: "200"},
		{name: "response EOF while waiting", action: "fin-before-continue", options: "use-ptr"},
		{name: "continue without final response", action: "fin", options: "stream"},
		{name: "reset while waiting", action: "reset", options: "use-ptr"},
		{name: "empty streamed upload", action: "empty", options: "stream"},
	}
}

func (tc httpExpectClientCase) body() string {
	switch tc.action {
	case "empty":
		return ""
	case "reject", "reset":
		return strings.Repeat("expect-body!", 8192)
	}
	if strings.Contains(tc.options, "eof-after-drain") {
		return strings.Repeat("expect-body!", 8192)
	}
	return "expect-body"
}

func (tc httpExpectClientCase) outputError(output string) error {
	want := httpExpectReply
	if strings.HasPrefix(tc.action, "fin") || tc.action == "reset" {
		want = "transport closed"
	}
	if !strings.Contains(output, want) {
		return fmt.Errorf("expected %q from CLI, got %q", want, output)
	}
	return nil
}

func (tc httpExpectClientCase) rejectStatus() string {
	if tc.finalStatus != "" {
		return tc.finalStatus
	}
	return "417"
}

type httpExpectClientPeer struct {
	quiet           func() error
	interim         func(status string, fragmented bool) error
	afterContinue   func() error
	setReadDeadline func(time.Time) error
	upload          func(onFirstData func() error) (string, error)
	final           func(status, body string) error
	abort           func(reset bool) error
	reject          func() error
}

func (p httpExpectClientPeer) exchange(tc httpExpectClientCase) error {
	if tc.action != "empty" && tc.action != "immediate" && tc.action != "fallback" {
		if err := p.quiet(); err != nil {
			return fmt.Errorf("before any response: %w", err)
		}
	}
	switch tc.action {
	case "immediate":
		if err := p.interim("100", false); err != nil {
			return err
		}
	case "continue", "fin":
		for _, status := range []string{"103", "199"} {
			if err := p.interim(status, false); err != nil {
				return err
			}
		}
		if err := p.quiet(); err != nil {
			return fmt.Errorf("after 103 and 199: %w", err)
		}
		if err := p.interim("100", tc.fragmented); err != nil {
			return err
		}
		if tc.action == "fin" {
			return p.abort(false)
		}
	case "reject":
		return p.reject()
	case "fin-before-continue":
		return p.abort(false)
	case "reset":
		return p.abort(true)
	}

	if p.afterContinue != nil && (tc.action == "immediate" || tc.action == "continue") {
		if err := p.afterContinue(); err != nil {
			return err
		}
	}
	resetReadDeadline := func() error {
		return p.setReadDeadline(time.Now().Add(6 * time.Second))
	}
	if err := resetReadDeadline(); err != nil {
		return err
	}
	var onFirstData func() error
	if tc.action != "empty" {
		onFirstData = resetReadDeadline
	}
	body, err := p.upload(onFirstData)
	if err != nil {
		return fmt.Errorf("reading upload after %s: %w", tc.action, err)
	}
	if body != tc.body() {
		return fmt.Errorf("upload length %d and contents differ from expected %d bytes", len(body), len(tc.body()))
	}
	if tc.action == "fallback" || tc.action == "continue" {
		// Send the late or duplicate 100 after verifying how the upload was released.
		if err := p.interim("100", false); err != nil {
			return err
		}
	}
	return p.final("200", httpExpectReply)
}

func httpExpectNoBytes(r io.Reader, deadline func(time.Time) error) error {
	if err := deadline(time.Now().Add(httpExpectQuiet)); err != nil {
		return err
	}
	var first [1]byte
	n, err := r.Read(first[:])
	if resetErr := deadline(time.Now().Add(6 * time.Second)); resetErr != nil {
		return resetErr
	}
	var timeout net.Error
	if n == 0 && errors.As(err, &timeout) && timeout.Timeout() {
		return nil
	}
	return fmt.Errorf("expected no request bytes, read %d byte(s), error %v", n, err)
}

func httpExpectListen(host, alpn string, secure bool) (net.Listener, string) {
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	AssertNil(err)
	AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
	if !secure {
		return listener, "http"
	}
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	if err != nil {
		listener.Close()
	}
	AssertNil(err)
	return tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}), "https"
}

func httpExpectTCPPeer(listener net.Listener, exchange func(net.Conn) error) <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
				return err
			}
			return exchange(conn)
		}()
	}()
	return done
}

func httpExpectRunClient(vpp *VppInstance, tc httpExpectClientCase, version, uri string) string {
	body := tc.body()
	data := ""
	if len(body) > 0 {
		file := "/tmp/http-expect-body"
		AssertNil(vpp.Container.CreateFile(file, body))
		data = "file " + file
	}
	options := tc.options
	if tc.action != "fallback" {
		options += " no-continue-fallback"
	}
	return vpp.Vppctl("http cli client %s method post fifo-size 4 %s header Expect:100-continue %s uri %s",
		version, options, data, uri)
}

func httpWaitClientSession(ctx context.Context, vpp *VppInstance, verbosity int, ready func(string) bool) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var last string
	for {
		var snapshot strings.Builder
		for thread := 0; thread <= vpp.CpuConfig.NumWorkers; thread++ {
			output, err := vpp.VppctlContext(ctx, "show session thread %d proto http verbose %d", thread, verbosity)
			if err != nil {
				return fmt.Errorf("waiting for HTTP session transition: %w (last snapshot: %s)", err, last)
			}
			if ready(output) {
				return nil
			}
			snapshot.WriteString(output)
		}
		last = snapshot.String()
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return fmt.Errorf("waiting for HTTP session transition: %w (last snapshot: %s)", ctx.Err(), last)
		}
	}
}

var httpClientTxFifoWithoutEvent = regexp.MustCompile(`Tx fifo: cursize ([0-9]+) [^\n]+\n(?:[ \t]+(?:head|vpp session|flags|ooo pool)[^\n]*\n)*[ \t]+session node event: not found`)

func httpClientFollowUpQueued(output string) bool {
	match := httpClientTxFifoWithoutEvent.FindStringSubmatch(output)
	if match == nil {
		return false
	}
	size, err := strconv.Atoi(match[1])
	return err == nil && size > 8 // The blocked upload alone occupies one pointer.
}

func Http1ExpectContinueClientShutdownTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	const body = "pointer-held-across-shutdown"
	for _, tc := range []struct {
		name       string
		reject     bool
		wantOutput string
	}{
		{"100 Continue releases the held upload after shutdown", false, httpExpectReply},
		{"a final rejection cancels the held upload after shutdown", true, "request failed, response code: 417 Expectation Failed"},
	} {
		By(tc.name)
		listener, scheme := httpExpectListen(s.HostAddr(), "http/1.1", false)
		done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil {
				return err
			}
			if request.Header.Get("Expect") != "100-continue" || request.ContentLength != int64(len(body)) {
				return fmt.Errorf("unexpected request framing: Expect=%q, Content-Length=%d",
					request.Header.Get("Expect"), request.ContentLength)
			}
			if err := httpWaitClientSession(context.Background(), vpp, 3, func(output string) bool {
				return strings.Contains(output, "APP-SHUTDOWN") && strings.Contains(output, "Tx fifo: cursize 8 ")
			}); err != nil {
				return fmt.Errorf("waiting for shutdown with the upload pointer still queued: %w", err)
			}
			if err := httpExpectNoBytes(reader, conn.SetReadDeadline); err != nil {
				return fmt.Errorf("before any response: %w", err)
			}
			if tc.reject {
				if _, err := io.WriteString(conn, "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); err != nil {
					return err
				}
				if b, err := reader.ReadByte(); err != io.EOF {
					return fmt.Errorf("expected client EOF without an upload after rejection, got byte %d, error %v", b, err)
				}
				return nil
			}
			if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				return err
			}
			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				return err
			}
			upload, err := io.ReadAll(request.Body)
			if err != nil || string(upload) != body {
				return fmt.Errorf("after shutdown and 100 Continue got %q, want %q: %v", upload, body, err)
			}
			_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(httpExpectReply), httpExpectReply)
			return err
		})
		output := vpp.Vppctl("http cli client method post use-ptr shutdown-before-continue header Expect:100-continue data %s uri %s://%s/echo",
			body, scheme, listener.Addr())
		listener.Close()
		AssertNil(<-done, output)
		AssertEqual(tc.wantOutput, strings.TrimSpace(output))
	}
}

func Http1ExpectContinueClientTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	var failures []string
	for _, tc := range httpExpectClientCases() {
		listener, scheme := httpExpectListen(s.HostAddr(), "http/1.1", tc.tls)
		done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil {
				return err
			}
			if tc.action != "empty" && !strings.EqualFold(request.Header.Get("Expect"), "100-continue") {
				return fmt.Errorf("missing 100-continue expectation in request")
			}
			quiet := func() error { return httpExpectNoBytes(reader, conn.SetReadDeadline) }
			final := func(status, body string) error {
				_, err := fmt.Fprintf(conn, "HTTP/1.1 %s Final\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
					status, len(body), body)
				return err
			}
			return (httpExpectClientPeer{
				quiet:           quiet,
				setReadDeadline: conn.SetReadDeadline,
				interim: func(status string, fragmented bool) error {
					if fragmented {
						if _, err := fmt.Fprintf(conn, "HTTP/1.1 %s Interim\r\n\r", status); err != nil {
							return err
						}
						if err := quiet(); err != nil {
							return fmt.Errorf("before the last byte of interim headers: %w", err)
						}
						_, err := io.WriteString(conn, "\n")
						return err
					}
					_, err := fmt.Fprintf(conn, "HTTP/1.1 %s Interim\r\n\r\n", status)
					return err
				},
				upload: func(onFirstData func() error) (string, error) {
					bodyReader := io.Reader(request.Body)
					if onFirstData != nil {
						var first [1]byte
						if _, err := io.ReadFull(bodyReader, first[:]); err != nil {
							return "", err
						}
						if err := onFirstData(); err != nil {
							return "", err
						}
						bodyReader = io.MultiReader(bytes.NewReader(first[:]), bodyReader)
					}
					body, err := io.ReadAll(bodyReader)
					return string(body), err
				},
				final: final,
				abort: func(reset bool) error {
					if reset {
						return conn.(*net.TCPConn).SetLinger(0)
					}
					if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
						return err
					}
					_, err := io.Copy(io.Discard, reader)
					return err
				},
				reject: func() error {
					_, err := fmt.Fprintf(conn, "HTTP/1.1 %s Final\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
						tc.rejectStatus(), len(httpExpectReply), httpExpectReply)
					if err != nil {
						return err
					}
					n, err := io.Copy(io.Discard, reader)
					if n != 0 {
						return fmt.Errorf("sent %d request bytes after final response", n)
					}
					return err
				},
			}).exchange(tc)
		})
		output := httpExpectRunClient(vpp, tc, "", scheme+"://"+listener.Addr().String()+"/echo")
		listener.Close()
		if err := <-done; err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tc.name, err))
		} else if err := tc.outputError(output); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tc.name, err))
		}
	}
	AssertEmpty(failures)
}

func Http1ExpectContinueClientRxFifoTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	cert, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	config := &tls.Config{
		Certificates:                []tls.Certificate{cert},
		NextProtos:                  []string{"http/1.1"},
		DynamicRecordSizingDisabled: true,
	}
	const interim = "HTTP/1.1 100 Continue\r\n\r\n"
	const fifoSize = 4 * 1024
	const msgSize = 88 // sizeof(http_msg_t) on 64-bit VPP
	prefix := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\nX-Pad: ", len(httpExpectReply))
	const terminator = "\r\n\r\n"

	for _, tc := range []struct {
		name                   string
		delta                  int
		waitUpload, fragmented bool
	}{
		{name: "headers one byte below capacity after upload", delta: -1, waitUpload: true},
		{name: "headers at capacity in the same TLS record as 100 Continue"},
		{name: "fragmented headers at capacity after 100 Continue", fragmented: true},
		{name: "headers one byte above capacity after 100 Continue", delta: 1},
	} {
		By(tc.name)
		controlLen := fifoSize - msgSize + tc.delta
		headers := prefix + strings.Repeat("x", controlLen-len(prefix)-len(terminator)) + terminator
		upload := httpExpectClientCase{action: "continue", options: "use-ptr"}
		tcpListener, _ := httpExpectListen(s.HostAddr(), "", false)
		listener := tls.NewListener(tcpListener, config)
		done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return err
			}
			if request.Header.Get("Expect") != "100-continue" {
				return fmt.Errorf("missing 100-continue expectation in request")
			}
			switch {
			case tc.waitUpload:
				if _, err := io.WriteString(conn, interim); err != nil {
					return err
				}
				body, err := io.ReadAll(request.Body)
				if err != nil {
					return err
				}
				if string(body) != upload.body() {
					return fmt.Errorf("unexpected upload %q", body)
				}
			case tc.fragmented:
				if _, err := io.WriteString(conn, interim+headers[:controlLen-1]); err != nil {
					return err
				}
				stagedHeaders := fmt.Sprintf("incomplete headers: %d bytes staged", controlLen-1)
				if err := httpWaitClientSession(context.Background(), vpp, 3, func(output string) bool {
					return strings.Contains(output, stagedHeaders)
				}); err != nil {
					return fmt.Errorf("waiting for the client to stage the incomplete response headers: %w", err)
				}
				headers = headers[controlLen-1:]
			default:
				headers = interim + headers
			}
			_, err = io.WriteString(conn, headers+httpExpectReply)
			return err
		})
		output := httpExpectRunClient(vpp, upload, "", "https://"+listener.Addr().String()+"/echo")
		listener.Close()
		AssertNil(<-done)
		if tc.delta > 0 {
			AssertContains(output, "transport closed")
		} else {
			AssertContains(output, httpExpectReply)
		}
	}
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(1, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "local HTTP failures"), stats)
	AssertEqual(7, HttpStatTotal(stats, "responses received"), stats)
	AssertEqual(4, HttpStatTotal(stats, "responses received 1xx"), stats)
	AssertEqual(3, HttpStatTotal(stats, "responses received 2xx"), stats)
}

type httpExpectServerCase struct {
	name, path, body                   string
	expect                             []string
	streamed, fragmented, ignoreExpect bool
}

func httpExpectServerCases() []httpExpectServerCase {
	return []httpExpectServerCase{
		{name: "fixed length", path: "/echo", body: "expect-body",
			expect: []string{"100-continue"}},
		{name: "fragmented request with repeated expectations", path: "/echo", body: "expect-body",
			expect: []string{"x-unsupported", "100-continue", "100-continue"}, fragmented: true},
		{name: "quoted continue inside an unsupported expectation", path: "/echo", body: "expect-body",
			expect: []string{`x-unsupported="before, 100-continue, after"`}, ignoreExpect: true},
		{name: "streamed body across FIFO boundaries", path: "/echo-stream-drain",
			body:   strings.Repeat("expect-body!", 8192),
			expect: []string{"100-continue"}, streamed: true},
	}
}

func http1ExpectReadReply(reader *bufio.Reader) (*http.Response, error) {
	return http.ReadResponse(reader, &http.Request{Method: "POST"})
}

func Http1ExpectContinueServerTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	cases := append(httpExpectServerCases(), httpExpectServerCase{
		name: "fragmented duplicate after continue", path: "/echo", body: "expect-body",
		expect: []string{"", "100-continue", "x-unsupported"}, fragmented: true,
	})
	for _, secure := range []bool{false, true} {
		address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
		scheme := "http"
		if secure {
			address = net.JoinHostPort(s.VppAddr(), s.Ports.Https)
			scheme = "https"
		}
		AssertEmpty(vpp.Vppctl("http cli server http1-only fifo-size 4 listener add uri %s://%s", scheme, address))
		for _, tc := range cases {
			By(fmt.Sprintf("%s over %s", tc.name, scheme))
			func() {
				dialer := net.Dialer{Timeout: defaultHttpTimeout}
				var conn net.Conn
				var err error
				if secure {
					conn, err = tls.DialWithDialer(&dialer, "tcp", address, &tls.Config{InsecureSkipVerify: true,
						NextProtos: []string{"http/1.1"}})
				} else {
					conn, err = dialer.Dial("tcp", address)
				}
				AssertNil(err)
				defer conn.Close()
				AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
				reader := bufio.NewReader(conn)
				wire := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\n", tc.path, address)
				const expectHeader = "eXpEcT:\t"
				var expectSplits [3]int
				for _, expect := range tc.expect {
					start := len(wire)
					wire += expectHeader + expect + " \r\n"
					expectSplits = [3]int{start + 3, start + len(expectHeader) + len(expect)/2, len(wire) - 1}
				}
				if tc.streamed {
					wire += "Transfer-Encoding: chunked\r\n"
				} else {
					wire += fmt.Sprintf("Content-Length: %d\r\n", len(tc.body))
				}
				wire += "\r\n"
				if tc.fragmented {
					start := 0
					for _, end := range append(expectSplits[:], len(wire)-2, len(wire)-1) {
						_, err = io.WriteString(conn, wire[start:end])
						AssertNil(err)
						AssertNil(httpExpectNoBytes(reader, conn.SetReadDeadline))
						start = end
					}
					wire = wire[start:]
				}
				_, err = io.WriteString(conn, wire)
				AssertNil(err)
				if tc.ignoreExpect {
					AssertNil(httpExpectNoBytes(reader, conn.SetReadDeadline), "quoted text must not trigger 100 Continue")
				} else {
					response, err := http1ExpectReadReply(reader)
					AssertNil(err, "expected 100 before sending request body")
					AssertHttpStatus(response, http.StatusContinue)
					AssertHttpHeaderNotPresent(response, "Content-Length")
					AssertEmpty(response.TransferEncoding)
					AssertNil(response.Body.Close())
				}
				body := tc.body
				if tc.streamed {
					body = httpCliChunkedBody(body)
				}
				_, err = io.WriteString(conn, body)
				AssertNil(err)
				response, err := http1ExpectReadReply(reader)
				AssertNil(err)
				AssertHttpStatus(response, http.StatusOK)
				data, err := io.ReadAll(response.Body)
				AssertNil(err)
				AssertEqual(tc.body, string(data))
				AssertNil(response.Body.Close())
				if !tc.streamed {
					_, err = io.WriteString(conn, "POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")
					AssertNil(err)
					response, err = http1ExpectReadReply(reader)
					AssertNil(err)
					AssertHttpStatus(response, http.StatusOK)
					AssertNil(response.Body.Close())
				}
			}()
		}
	}
}

func Http1ExpectContinueServerLifecycleTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server http1-only fifo-size 4 uri http://%s", address))
	for _, tc := range []struct {
		name, wire string
		status     int
	}{
		{"known empty", "POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n", 200},
		{"early application reply", "POST /show/version HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n", 405},
		{"HTTP/1.0", "POST /echo HTTP/1.0\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n", 0},
		{"invalid framing", "POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: x\r\n\r\n", 400},
		{"eager upload", "POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nbody", 200},
		{"unsupported expectation with eager upload", "POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: x-unsupported\r\nContent-Length: 4\r\n\r\nbody", 200},
		{"FIN before complete request headers", "POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\n", 0},
		{"FIN before declared body ends", "POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n", 0},
	} {
		By(tc.name)
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
			_, err = io.WriteString(conn, tc.wire)
			AssertNil(err)
			reader := bufio.NewReader(conn)
			if tc.name == "FIN before declared body ends" {
				response, err := http1ExpectReadReply(reader)
				AssertNil(err)
				AssertHttpStatus(response, http.StatusContinue)
				AssertNil(response.Body.Close())
				_, err = io.WriteString(conn, "short")
				AssertNil(err)
			}
			if tc.status == 0 {
				AssertNil(conn.(*net.TCPConn).CloseWrite())
			}
			if tc.name == "FIN before complete request headers" {
				_, err := reader.Peek(1)
				AssertEqual(io.EOF, err)
				return
			}
			response, err := http1ExpectReadReply(reader)
			if tc.name == "HTTP/1.0" || tc.name == "FIN before declared body ends" {
				if err != nil {
					var timeout net.Error
					AssertEqual(false, errors.As(err, &timeout) && timeout.Timeout())
					return
				}
				AssertNotEqual(http.StatusContinue, response.StatusCode)
				AssertEqual(true, response.StatusCode >= 400)
				return
			}
			AssertNil(err)
			if tc.name == "eager upload" && response.StatusCode == http.StatusContinue {
				AssertNil(response.Body.Close())
				response, err = http1ExpectReadReply(reader)
				AssertNil(err)
			}
			AssertHttpStatus(response, tc.status)
			if tc.status == 405 {
				AssertEqual(true, response.Close, "unread request body requires closing the connection")
			}
			body, err := io.ReadAll(response.Body)
			AssertNil(err)
			AssertNil(response.Body.Close())
			if tc.name == "eager upload" || tc.name == "unsupported expectation with eager upload" {
				AssertEqual("body", string(body))
			}
		}()
	}
}

func HttpExpectContinueEndToEndTest(s *VethsSuite) {
	server, client := s.Containers.ServerVpp.VppInstance, s.Containers.ClientVpp.VppInstance
	ip := s.Interfaces.Server.Ip4AddressString()
	clear := "http://" + net.JoinHostPort(ip, s.Ports.Port1)
	secure := "https://" + net.JoinHostPort(ip, s.Ports.Port2)
	AssertEmpty(server.Vppctl("http cli server fifo-size 4 uri %s", clear))
	AssertEmpty(server.Vppctl("http cli server http3-enabled listener add uri %s", secure))
	assertDelta := func(before, after, counter string, expected int) {
		AssertEqual(expected, HttpStatTotal(after, counter)-HttpStatTotal(before, counter),
			"%s delta\nbefore:\n%s\nafter:\n%s", counter, before, after)
	}
	serverBefore, clientBefore := server.Vppctl("show http stats"), client.Vppctl("show http stats")
	const body = "expect-body"
	for _, version := range []struct{ name, option, uri string }{
		{"HTTP/1", "", clear},
		{"HTTP/2", "http2", secure},
		{"HTTP/3", "http3", secure},
	} {
		By(version.name)
		output := client.Vppctl("http cli client %s method post fifo-size 4 data %s header Expect:100-continue uri %s/echo",
			version.option, body, version.uri)
		AssertEqual(body, strings.TrimSpace(output))
		serverAfter, clientAfter := server.Vppctl("show http stats"), client.Vppctl("show http stats")
		assertDelta(clientBefore, clientAfter, "requests sent", 1)
		assertDelta(serverBefore, serverAfter, "requests received", 1)
		assertDelta(serverBefore, serverAfter, "responses sent", 2)
		assertDelta(clientBefore, clientAfter, "responses received", 2)
		serverBefore, clientBefore = serverAfter, clientAfter
	}

	for _, side := range []struct {
		vpp                                *VppInstance
		aggregate, requestDir, responseDir string
	}{
		{server, serverBefore, "received", "sent"},
		{client, clientBefore, "sent", "received"},
	} {
		requests := "requests " + side.requestDir
		responses := "responses " + side.responseDir
		counters := []struct {
			label string
			want  int
		}{
			{requests, 1}, {responses, 2}, {responses + " 1xx", 1},
			{responses + " 2xx", 1}, {responses + " 3xx", 0},
			{responses + " 4xx", 0}, {responses + " 5xx", 0},
		}
		for version := 1; version <= 3; version++ {
			stats := side.vpp.Vppctl("show http stats version %d", version)
			for _, counter := range counters {
				AssertEqual(counter.want, HttpStatTotal(stats, counter.label), stats)
			}
		}
		for _, counter := range counters {
			AssertEqual(3*counter.want, HttpStatTotal(side.aggregate, counter.label), side.aggregate)
		}
	}
}

// Use complete HTTP implementations as peers as well as the raw framing peers.
// Both directions stream, and response trailers must not become application data.
func httpStreamingInteropHandler(major int, body string, handled chan<- error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err == nil && (r.ProtoMajor != major || r.Header.Get("Content-Length") != "" ||
			r.ContentLength > 0 || string(data) != body) {
			err = fmt.Errorf("%s %s: content-length=%d, received %d of %d bytes", r.Method,
				r.Proto, r.ContentLength, len(data), len(body))
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			handled <- err
			return
		}
		checksum := fmt.Sprintf("%x", sha256.Sum256(data))
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Trailer", "X-Checksum")
		_, err = io.WriteString(w, checksum[:16])
		w.(http.Flusher).Flush()
		if err == nil {
			time.Sleep(10 * time.Millisecond)
			_, err = io.WriteString(w, checksum[16:])
		}
		w.Header().Set("X-Checksum", "discarded-trailer")
		handled <- err
	})
}

// Exercise EOF timing and FIFO backpressure with POST, plus GET and PUT smoke cases.
func httpStreamingTxCases(largeBody string) []struct{ method, body, options string } {
	return []struct{ method, body, options string }{
		{method: "POST"},
		{method: "POST", options: "eof-after-drain tx-delay 0.001"},
		{method: "POST", body: largeBody},
		{method: "POST", body: largeBody, options: "eof-after-drain tx-delay 0.001"},
		{method: "GET", body: "small-body"},
		{method: "PUT", body: "small-body"},
	}
}

// Each shutdown mode needs empty and backpressured bodies; method dispatch is shared.
func httpStreamingServerTxCases(largeBody string) []struct{ method, path, body string } {
	cases := []struct{ method, path, body string }{
		{method: "GET", path: "/echo-stream", body: "small-body"},
		{method: "PUT", path: "/echo-stream", body: "small-body"},
	}
	for _, path := range []string{"/echo-stream", "/echo-stream-drain", "/echo-stream-close"} {
		for _, body := range []string{"", largeBody} {
			cases = append(cases, struct{ method, path, body string }{"POST", path, body})
		}
	}
	return cases
}

func httpStreamingInteropClients(vpp *VppInstance, major int, address, body string, handled <-chan error) {
	file := "/tmp/http-interop-body"
	AssertNil(vpp.Container.CreateFile(file, body))
	version, scheme := "", "http"
	if major > 1 {
		version = fmt.Sprintf("http%d ", major)
	}
	if major == 3 {
		scheme = "https"
	}
	uri := scheme + "://" + address + "/echo"
	checksum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	for _, method := range []string{"post", "generic-put"} {
		By(fmt.Sprintf("HTTP/%d %s: %d bytes", major, method, len(body)))
		var output string
		if method == "generic-put" {
			output = vpp.Vppctl("http client %sput verbose timeout 5 fifo-size 4k file %s uri %s", version, file, uri)
			AssertContains(output, "200 OK")
			AssertContains(output, checksum)
		} else {
			output = vpp.Vppctl("http cli client %sstream method %s fifo-size 4 file %s uri %s", version, method, file, uri)
			AssertEqual(checksum, strings.TrimSpace(output))
		}
		AssertNotContains(output, "discarded-trailer")
		select {
		case err := <-handled:
			AssertNil(err)
		case <-time.After(5 * time.Second):
			Fail("HTTP peer did not finish the streamed request")
		}
	}
}

func Http1StreamingInteropTest(s *Http1Suite) {
	for _, body := range []string{"", strings.Repeat("interoperable-stream!", 12000)} {
		func() {
			listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), "0"))
			AssertNil(err)
			handled := make(chan error, 1)
			server := &http.Server{Handler: httpStreamingInteropHandler(1, body, handled), ReadTimeout: 5 * time.Second}
			defer server.Close()
			go server.Serve(listener)
			httpStreamingInteropClients(s.Containers.Vpp.VppInstance, 1, listener.Addr().String(), body, handled)
		}()
	}
}

func httpServerStreamingInterop(client *http.Client, major int, uri string, bodies ...string) {
	defer client.CloseIdleConnections()
	if len(bodies) == 0 {
		bodies = []string{"", strings.Repeat("streamed\x00body\r\n", 90000)}
	}
	for _, body := range bodies {
		By(fmt.Sprintf("Go HTTP/%d POST: %d bytes with request trailers", major, len(body)))
		// Hide the reader's size from net/http to require EOF framing.
		request, err := http.NewRequest("POST", uri+"/echo-stream", io.NopCloser(strings.NewReader(body)))
		AssertNil(err)
		request.ContentLength = -1
		request.Trailer = http.Header{"X-Checksum": {"discarded-request-trailer"}}
		response, err := client.Do(request)
		AssertNil(err)
		AssertEqual(major, response.ProtoMajor)
		AssertEqual(http.StatusOK, response.StatusCode)
		AssertEqual("", response.Header.Get("Content-Length"))
		data, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertNil(response.Body.Close())
		AssertEqual(len(body), len(data))
		AssertEqual(sha256.Sum256([]byte(body)), sha256.Sum256(data))
	}
}

func Http1ServerStreamingInteropTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	client := &http.Client{Transport: &http.Transport{}, Timeout: 8 * time.Second}
	httpServerStreamingInterop(client, 1, "http://"+address)
}

// helper interface for ip4/6 HttpClientGet tests
type httpClientGetInterface interface {
	HostAddr() string
	LogHttpReq(bool) http.HandlerFunc
}

func httpDownloadBenchmark(experiment *gmeasure.Experiment, data any) {
	url, isValid := data.(string)
	AssertEqual(true, isValid)
	client := NewHttpClient(defaultHttpTimeout, false)
	req, err := http.NewRequest("GET", url, nil)
	AssertNil(err, fmt.Sprint(err))
	t := time.Now()
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	AssertHttpStatus(resp, 200)
	_, err = io.ReadAll(resp.Body)
	AssertNil(err, fmt.Sprint(err))
	duration := time.Since(t)
	experiment.RecordValue("Download Speed", (float64(resp.ContentLength)/1024/1024)/duration.Seconds(), gmeasure.Units("MB/s"), gmeasure.Precision(2))
}

func HttpGetTpsInterruptModeTest(s *Http1Suite) {
	HttpGetTpsTest(s)
}

func HttpGetTpsTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	url := "http://" + serverAddress + "/test_file_10M"

	vpp.Vppctl("http tps uri http://%s", serverAddress)

	s.RunBenchmark("HTTP tps download 10M", 10, 0, httpDownloadBenchmark, url)
}

func HttpGetTpsTlsTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	url := "https://" + serverAddress + "/test_file_10M"

	vpp.Vppctl("http tps uri https://%s", serverAddress)

	s.RunBenchmark("HTTP tps download 10M", 10, 0, httpDownloadBenchmark, url)
}

func httpUploadBenchmark(experiment *gmeasure.Experiment, data any) {
	url, isValid := data.(string)
	AssertEqual(true, isValid)
	body := make([]byte, 10485760)
	_, err := rand.Read(body)
	client := NewHttpClient(defaultHttpTimeout, false)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(body))
	AssertNil(err, fmt.Sprint(err))
	t := time.Now()
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	AssertHttpStatus(resp, 200)
	_, err = io.ReadAll(resp.Body)
	AssertNil(err, fmt.Sprint(err))
	duration := time.Since(t)
	experiment.RecordValue("Upload Speed", (float64(req.ContentLength)/1024/1024)/duration.Seconds(), gmeasure.Units("MB/s"), gmeasure.Precision(2))
}

func HttpPostTpsInterruptModeTest(s *Http1Suite) {
	HttpPostTpsTest(s)
}

func HttpPostTpsTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	url := "http://" + serverAddress + "/test_file_10M"

	vpp.Vppctl("http tps uri http://%s", serverAddress)

	s.RunBenchmark("HTTP tps upload 10M", 10, 0, httpUploadBenchmark, url)
}

func HttpPostTpsTlsTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	url := "https://" + serverAddress + "/test_file_10M"

	vpp.Vppctl("http tps uri https://%s", serverAddress)

	s.RunBenchmark("HTTP tps upload 10M", 10, 0, httpUploadBenchmark, url)
}

func HttpPersistentConnectionTest(s *Http1Suite) {
	// testing url handler app do not support multi-thread
	s.SkipIfMultiWorker()
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers"))
	Log(vpp.Vppctl("test-url-handler enable"))

	transport := http.DefaultTransport
	transport.(*http.Transport).Proxy = nil
	transport.(*http.Transport).DisableKeepAlives = false
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Second * 30,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}}

	body := []byte("{\"sandwich\": {\"spam\": 2, \"eggs\": 1}}")
	req, err := http.NewRequest("POST", "http://"+serverAddress+"/test3", bytes.NewBuffer(body))
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertEqual(false, resp.Close)
	AssertHttpContentLength(resp, int64(0))
	o1 := vpp.Vppctl("show session verbose proto http state ready")
	Log(o1)
	AssertContains(o1, "established")

	req, err = http.NewRequest("GET", "http://"+serverAddress+"/test1", nil)
	AssertNil(err, fmt.Sprint(err))
	clientTrace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			AssertEqual(true, info.Reused, "connection not reused")
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), clientTrace))
	resp, err = client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertEqual(false, resp.Close)
	AssertHttpBody(resp, "hello")
	o2 := vpp.Vppctl("show session verbose proto http state ready")
	Log(o2)
	AssertContains(o2, "established")
	AssertEqual(o1, o2)

	req, err = http.NewRequest("GET", "http://"+serverAddress+"/test2", nil)
	AssertNil(err, fmt.Sprint(err))
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), clientTrace))
	resp, err = client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertEqual(false, resp.Close)
	AssertHttpBody(resp, "some data")
	o2 = vpp.Vppctl("show session verbose proto http state ready")
	Log(o2)
	AssertContains(o2, "established")
	AssertEqual(o1, o2)
}

func Http1PeerCloseTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://%s", address))
	body := strings.Repeat("response body!", 8192)
	for _, tc := range []struct {
		name, method, path, body string
		chunked                  bool
	}{
		{name: "bodyless", method: "HEAD", path: "/show/version"},
		{name: "fixed length", method: "POST", path: "/echo", body: body},
		{name: "chunked", method: "POST", path: "/echo-stream-drain", body: body, chunked: true},
		{name: "empty chunked", method: "POST", path: "/echo-stream", chunked: true},
	} {
		By(tc.name)
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
			request, err := http.NewRequest(tc.method, "http://"+address+tc.path, strings.NewReader(tc.body))
			AssertNil(err)
			request.Close = true
			AssertNil(request.Write(conn))

			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, request)
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			AssertEqual(true, response.Close)
			if tc.chunked {
				AssertEqual([]string{"chunked"}, response.TransferEncoding)
			} else if tc.method != "HEAD" {
				AssertEqual(int64(len(tc.body)), response.ContentLength)
			}
			data, err := io.ReadAll(response.Body)
			AssertNil(err)
			AssertEqual(true, tc.body == string(data), "response differs, received %d bytes", len(data))
			AssertNil(response.Body.Close())
			_, err = reader.ReadByte()
			AssertEqual(io.EOF, err, "the completed response must be followed by EOF")
		}()
	}
}

func Http10ResponseFramingTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://%s", address))
	body := strings.Repeat("response body!", 8192)
	for _, tc := range []struct {
		name, method, path, headers, body, contentLength string
	}{
		{name: "missing Host", method: "GET", path: "/echo", contentLength: "0"},
		{name: "legacy keep-alive", method: "POST", path: "/echo",
			headers: "Host: example.com\r\nConnection: keep-alive\r\n", body: body, contentLength: strconv.Itoa(len(body))},
		{name: "streamed", method: "POST", path: "/echo-stream-drain", body: body},
		{name: "empty stream", method: "GET", path: "/echo-stream"},
	} {
		By(tc.name)
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))

			request := fmt.Sprintf("%s %s HTTP/1.0\r\n%s", tc.method, tc.path, tc.headers)
			if tc.body != "" {
				request += fmt.Sprintf("Content-Length: %d\r\n", len(tc.body))
			}
			_, err = io.WriteString(conn, request+"\r\n"+tc.body)
			AssertNil(err)

			reader := bufio.NewReader(conn)
			status, err := reader.ReadString('\n')
			AssertNil(err)
			AssertEqual("HTTP/1.1 200 OK\r\n", status)
			headers, err := textproto.NewReader(reader).ReadMIMEHeader()
			AssertNil(err)
			AssertEqual("close", headers.Get("Connection"))
			AssertEmpty(headers.Values("Transfer-Encoding"))
			AssertEqual(tc.contentLength, headers.Get("Content-Length"))
			data, err := io.ReadAll(reader)
			AssertNil(err, "the completed response must be followed by EOF")
			AssertEqual(true, tc.body == string(data), "response differs, received %d bytes", len(data))
		}()
	}
}

func awaitHTTP1CLI(vpp *VppInstance, timeout time.Duration, matcher types.GomegaMatcher, command string, args ...any) {
	GinkgoHelper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	Eventually(ctx, func() (string, error) {
		return vpp.VppctlContext(ctx, command, args...)
	}).WithPolling(50*time.Millisecond).Should(matcher, "VPP CLI probe %s", command)
}

func awaitHTTP1HeldReply(vpp *VppInstance, conn net.Conn) {
	GinkgoHelper()
	peer := conn.LocalAddr().(*net.TCPAddr)
	heldReply := fmt.Sprintf("held reply for peer %s port %d", peer.IP, peer.Port)
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(strings.TrimSpace, Equal(heldReply)),
		"show http cli held-reply")
}

func http1HoldReply(vpp *VppInstance, address string) *net.TCPConn {
	GinkgoHelper()
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	DeferCleanup(func() { conn.Close() })
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "GET /test_held HTTP/1.1\r\nHost: %s\r\n\r\n", address)
	AssertNil(err)
	awaitHTTP1HeldReply(vpp, conn)
	return conn.(*net.TCPConn)
}

func HttpPipeliningTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	payload := strings.Repeat("first response\r\n", 128<<10)
	_, err := vpp.Container.Exec(false, "mkdir -p "+wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+"/reply.txt", payload))
	AssertEmpty(vpp.Vppctl("http static server www-root %s uri tcp://%s", wwwRootPath, address))

	req1 := "GET /reply.txt HTTP/1.1\r\nHost: " + address + "\r\n\r\n"
	req2 := "GET /second.txt HTTP/1.1\r\nHost: " + address + "\r\n\r\n"
	for _, together := range []bool{true, false} {
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
			initial := req1
			if together {
				By("Sending both requests in one write")
				initial += req2
			} else {
				By("Sending the second request after reading the first response headers")
				// The body exceeds both the transport TX FIFO and the client's receive window.
				AssertNil(conn.(*net.TCPConn).SetReadBuffer(32 << 10))
			}
			_, err = io.WriteString(conn, initial)
			AssertNil(err)

			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			AssertNil(err)
			AssertHttpStatus(resp, http.StatusOK)
			AssertEqual(int64(len(payload)), resp.ContentLength)
			AssertEqual(together, resp.Close)
			if !together {
				_, err = io.WriteString(conn, req2)
				AssertNil(err)
				// Keep the response backpressured until VPP receives the second request.
				awaitHTTP1CLI(vpp, defaultHttpTimeout,
					ContainSubstring(fmt.Sprintf(" rcv_nxt %d ", 1+len(req1)+len(req2))),
					"show session tcp %s->%s", address, conn.LocalAddr())
				AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
			}
			body, err := io.ReadAll(resp.Body)
			AssertNil(err)
			AssertEqual(true, string(body) == payload, "first response differs, received %d bytes", len(body))
			AssertNil(resp.Body.Close())
			_, err = reader.ReadByte()
			AssertEqual(io.EOF, err, "the completed response must be followed by EOF")
		}()
	}
}

func HttpPipeliningPendingReplyTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	if vpp.CpuConfig.NumWorkers > 0 {
		Skip("the HTTP CLI server holds replies on the main thread")
	}
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http cli server uri http://%s", address))

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))

	req1 := "GET /test_held HTTP/1.1\r\nHost: " + address + "\r\n\r\n"
	req2 := "GET /echo HTTP/1.1\r\nHost: " + address + "\r\n\r\n"
	_, err = io.WriteString(conn, req1)
	AssertNil(err)
	awaitHTTP1HeldReply(vpp, conn)
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = io.WriteString(conn, req2)
	AssertNil(err)
	// The relative sequence numbers include the SYN. An empty RX FIFO
	// proves HTTP consumed the input before VPP sent any response bytes.
	awaitHTTP1CLI(vpp, defaultHttpTimeout, And(
		ContainSubstring(" snd_nxt 1 "),
		ContainSubstring(fmt.Sprintf(" rcv_nxt %d ", 1+len(req1)+len(req2))),
		ContainSubstring("Rx fifo: cursize 0 ")),
		"show session tcp %s->%s", address, conn.LocalAddr())
	ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
	output, err := vpp.VppctlContext(ctx, "http cli release")
	cancel()
	AssertNil(err)
	AssertEmpty(output)

	AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	AssertEqual(int64(len("held data")), resp.ContentLength)
	AssertEqual(true, resp.Close)
	AssertHttpBody(resp, "held data")
	AssertNil(resp.Body.Close())
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err, "the completed response must be followed by EOF")
}

func HttpHeldReplyCleanupTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	if vpp.CpuConfig.NumWorkers > 0 {
		Skip("the HTTP CLI server holds replies on the main thread")
	}
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http cli server uri http://%s", address))
	ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
	baseline, err := vpp.VppctlContext(ctx, "show session")
	cancel()
	AssertNil(err)

	conn := http1HoldReply(vpp, address)
	AssertNil(conn.SetLinger(0))
	AssertNil(conn.Close())
	awaitHTTP1CLI(vpp, defaultHttpTimeout, Equal(baseline), "show session")

	replacement, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer replacement.Close()
	AssertNil(replacement.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(replacement, "GET /echo HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\nping", address)
	AssertNil(err)
	resp, err := http.ReadResponse(bufio.NewReader(replacement), &http.Request{Method: http.MethodGet})
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	AssertHttpBody(resp, "ping")
	AssertNil(resp.Body.Close())
	ctx, cancel = context.WithTimeout(context.Background(), defaultHttpTimeout)
	defer cancel()
	output, err := vpp.VppctlContext(ctx, "http cli release")
	AssertNil(err)
	AssertContains(output, "no HTTP reply is held")
}

func HttpHeldReplyDetachTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	if vpp.CpuConfig.NumWorkers > 0 {
		Skip("the HTTP CLI server holds replies on the main thread")
	}
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http cli server uri http://%s", address))
	http1HoldReply(vpp, address)

	AssertEmpty(vpp.Vppctl("http cli server listener del uri http://%s", address))
	AssertEmpty(vpp.Vppctl("show http cli held-reply"))
	AssertEmpty(vpp.Vppctl("http cli server uri http://%s", address))

	conn := http1HoldReply(vpp, address)
	AssertEmpty(vpp.Vppctl("http cli release"))
	AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	AssertHttpBody(resp, "held data")
	AssertNil(resp.Body.Close())
}

func HttpCliTest(s *VethsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1

	cliServerCmd := "http cli server uri http://" + serverAddress
	s.Containers.ServerVpp.VppInstance.Vppctl(cliServerCmd)

	o := s.Containers.ClientVpp.VppInstance.Vppctl("http cli client" +
		" uri http://" + serverAddress + "/show/vlib/graph")

	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")

	/* test client session cleanup */
	clientCleanupDone := false
	for range 30 {
		o := s.Containers.ClientVpp.VppInstance.Vppctl("show session verbose 2")
		if !strings.Contains(o, "->"+serverAddress) {
			clientCleanupDone = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	AssertEqual(true, clientCleanupDone)

	/* test server app stop listen */
	s.Containers.ServerVpp.VppInstance.Vppctl(cliServerCmd + " listener del")
	o = s.Containers.ServerVpp.VppInstance.Vppctl("show session verbose proto http")
	AssertNotContains(o, "LISTEN")

	clientVpp := s.Containers.ClientVpp.VppInstance
	o = clientVpp.Vppctl("show http stats")
	Log(o)
	header, _, _ := strings.Cut(o, "\n")
	AssertEqual([]string{"Counter", "Total"}, strings.Fields(header))
	AssertEqual(1, HttpStatTotal(o, "connections established"))
	AssertEqual(1, HttpStatTotal(o, "requests sent"))
	AssertEqual(1, HttpStatTotal(o, "responses received"))

	nThreads := clientVpp.CpuConfig.NumWorkers + 1
	var requestsSent, responsesOK, connectionsEstablished uint64
	for thread := range nThreads {
		stats := clientVpp.Vppctl("show http stats thread %d", thread)
		header, _, _ := strings.Cut(stats, "\n")
		AssertEqual([]string{"Counter", "Total", "Thread", strconv.Itoa(thread)}, strings.Fields(header))
		counts := StatTableValues(stats, "requests sent")
		AssertEqual(2, len(counts), stats)
		AssertEqual(uint64(1), counts[0], stats)
		requestsSent += counts[1]
		stats = clientVpp.Vppctl("show http stats version 1 thread %d", thread)
		counts = StatTableValues(stats, "responses received 2xx")
		AssertEqual(2, len(counts), stats)
		AssertEqual(uint64(1), counts[0], stats)
		responsesOK += counts[1]
		counts = StatTableValues(stats, "connections established")
		AssertEqual(2, len(counts), stats)
		AssertEqual(uint64(1), counts[0], stats)
		connectionsEstablished += counts[1]
	}
	AssertEqual(uint64(1), requestsSent)
	AssertEqual(uint64(1), responsesOK)
	AssertEqual(uint64(1), connectionsEstablished)
	AssertContains(clientVpp.Vppctl("show http stats thread %d", nThreads), "invalid HTTP thread")
	AssertEmpty(clientVpp.Vppctl("clear http stats"))
	for thread := range nThreads {
		stats := clientVpp.Vppctl("show http stats thread %d", thread)
		AssertEqual([]uint64{0, 0}, StatTableValues(stats, "requests sent"))
		AssertEqual([]uint64{0, 0}, StatTableValues(stats, "responses received 2xx"))
		AssertEqual([]uint64{0, 0}, StatTableValues(stats, "connections established"))
	}

	o = s.Containers.ServerVpp.VppInstance.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections accepted"))
	AssertEqual(1, HttpStatTotal(o, "requests received"))
	AssertEqual(1, HttpStatTotal(o, "responses sent"))
}

func HttpCliTlsTest(s *VethsSuite) {
	uri := "https://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1

	s.Containers.ServerVpp.VppInstance.Vppctl("http cli server http1-only uri " + uri)

	o := s.Containers.ClientVpp.VppInstance.Vppctl("http cli client" +
		" uri " + uri + "/show/version")
	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")

	/* second request to test postponed ho-cleanup */
	o = s.Containers.ClientVpp.VppInstance.Vppctl("http cli client" +
		" uri " + uri + "/show/version")
	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")
	httpCliMethodsEndToEnd(s.Containers.ClientVpp.VppInstance, uri, "")
}

func HttpCliConnectErrorTest(s *VethsSuite) {
	uri := "http://" + s.Interfaces.Server.Ip4AddressString() + "/80"
	vpp := s.Containers.ClientVpp.VppInstance

	o := vpp.Vppctl("http cli client" +
		" uri " + uri + "/show/vlib/graph")

	Log(o)
	AssertContains(o, "failed to connect")
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(1, HttpStatTotal(stats, "connections setup failed transport"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections established"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections closed"), stats)
}

func HttpCliConnectNoRouteTest(s *VethsSuite) {
	vpp := s.Containers.ClientVpp.VppInstance
	for _, scheme := range []string{"http", "https"} {
		o := vpp.Vppctl("http cli client uri %s://198.51.100.1/no/route", scheme)
		Log(o)
		AssertContains(o, "failed to connect")
	}
	const counter = "connections setup failed transport"
	stats := vpp.Vppctl("show http stats")
	AssertEqual(2, HttpStatTotal(stats, counter), stats)
	stats = vpp.Vppctl("show http stats version 1")
	AssertEqual(1, HttpStatTotal(stats, counter), stats)
	for version := 2; version <= 3; version++ {
		stats = vpp.Vppctl("show http stats version %d", version)
		AssertEqual(0, HttpStatTotal(stats, counter), stats)
	}
}

func HttpCliListenTcpPortInUseTest(s *VethsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	conflictAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port2
	serverVpp := s.Containers.ServerVpp.VppInstance

	serverVpp.Vppctl("http cli server uri http://" + serverAddress)
	serverVpp.Vppctl("vperf server uri tcp://" +
		s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port2)

	o := serverVpp.Vppctl("http cli server listener add uri http://" + conflictAddress)

	Log(o)
	AssertContains(o, "failed to start listening")
}

func httpCliTestServer(s *Http1Suite) (*ghttp.Server, string) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Http)
	listener, err := net.Listen("tcp", address)
	AssertNil(err)
	server := ghttp.NewUnstartedServer()
	server.HTTPTestServer.Listener = listener
	return server, address
}

func httpCliVerifyRequest(method, target, address, body string, headers http.Header, accept bool) http.HandlerFunc {
	return ghttp.CombineHandlers(
		ghttp.VerifyRequest(method, target),
		ghttp.VerifyHeader(headers),
		ghttp.VerifyBody([]byte(body)),
		func(w http.ResponseWriter, r *http.Request) {
			AssertEqual("HTTP/1.1", r.Proto)
			AssertEqual(address, r.Host)
			AssertEqual("http_cli_client", r.UserAgent())
			AssertEmpty(r.TransferEncoding)
			AssertEqual(int64(len(body)), r.ContentLength)
			if len(body) > 0 || method != "GET" {
				AssertEqual(strconv.Itoa(len(body)), r.Header.Get("Content-Length"))
			} else {
				AssertEmpty(r.Header.Get("Content-Length"))
			}
			if accept {
				AssertEqual("text/html", r.Header.Get("Accept"))
			} else {
				AssertEmpty(r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, err := io.WriteString(w, body)
			AssertNil(err)
		},
	)
}

func httpCliClientBodyTest(s *Http1Suite, method string, usePtr bool) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("0123456789AbCdEf", 8*1024)
	file := "/tmp/http-cli-body.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	server, address := httpCliTestServer(s)
	server.AppendHandlers(httpCliVerifyRequest(method, "/echo", address, body,
		http.Header{"X-Test": {"body"}}, true))
	server.Start()
	defer server.Close()
	options := ""
	if usePtr {
		options = " use-ptr"
	}
	output := vpp.Vppctl("http cli client method %s file %s fifo-size 4 header X-Test:body%s uri http://%s/echo",
		strings.ToLower(method), file, options, address)
	AssertEqual(body, strings.TrimSpace(output))
	AssertEqual(1, len(server.ReceivedRequests()))
}

func HttpCliClientGetBodyTest(s *Http1Suite) {
	httpCliClientBodyTest(s, "GET", false)
}
func HttpCliClientGetBodyPtrTest(s *Http1Suite) {
	httpCliClientBodyTest(s, "GET", true)
}
func HttpCliClientPostBodyTest(s *Http1Suite) {
	httpCliClientBodyTest(s, "POST", false)
}
func HttpCliClientPostBodyPtrTest(s *Http1Suite) {
	httpCliClientBodyTest(s, "POST", true)
}
func HttpCliClientPutBodyTest(s *Http1Suite) {
	httpCliClientBodyTest(s, "PUT", false)
}
func HttpCliClientPutBodyPtrTest(s *Http1Suite) {
	httpCliClientBodyTest(s, "PUT", true)
}

func HttpCliClientEmptyBodyTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	AssertNil(vpp.Container.CreateFile("/tmp/http-cli-empty.txt", ""))
	server, address := httpCliTestServer(s)
	for range 2 {
		for _, method := range []string{"GET", "POST"} {
			server.AppendHandlers(httpCliVerifyRequest(method, "/echo", address, "", nil, true))
		}
		server.AppendHandlers(httpCliVerifyRequest("POST", "/echo", address, "", nil, true))
	}
	server.Start()
	defer server.Close()
	for _, options := range []string{"", "use-ptr"} {
		for _, method := range []string{"get", "post"} {
			output := vpp.Vppctl("http cli client method %s %s uri http://%s/echo", method, options, address)
			AssertEmpty(strings.TrimSpace(output))
		}
		output := vpp.Vppctl("http cli client method post file /tmp/http-cli-empty.txt %s uri http://%s/echo", options, address)
		AssertEmpty(strings.TrimSpace(output))
		output = vpp.Vppctl("http cli client method put %s uri http://%s/echo", options, address)
		AssertContains(output, "transport closed")
	}
	AssertEqual(6, len(server.ReceivedRequests()))
}

func HttpCliClientNoHeadersTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	server, address := httpCliTestServer(s)
	for range 2 {
		server.AppendHandlers(httpCliVerifyRequest("GET", "/echo", address, "", nil, false))
		server.AppendHandlers(httpCliVerifyRequest("POST", "/echo", address, "no-headers-body", nil, false))
	}
	server.Start()
	defer server.Close()
	for _, options := range []string{"", "use-ptr"} {
		output := vpp.Vppctl("http cli client no-headers %s uri http://%s/echo", options, address)
		AssertEmpty(strings.TrimSpace(output))
		output = vpp.Vppctl("http cli client method post data no-headers-body no-headers %s uri http://%s/echo", options, address)
		AssertEqual("no-headers-body", strings.TrimSpace(output))
	}
	AssertEqual(4, len(server.ReceivedRequests()))
}

func HttpCliClientHeadersTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	target := "/" + strings.Repeat("long-target-", 128)
	value := strings.Repeat("header-value-", 128)
	body := "body-after-headers"
	server, address := httpCliTestServer(s)
	for range 2 {
		server.AppendHandlers(httpCliVerifyRequest("POST", target, address, body,
			http.Header{"X-First": {value}, "X-Second": {"second"}, "X-Last": {"last"}}, true))
	}
	server.Start()
	defer server.Close()
	for _, options := range []string{"", "use-ptr"} {
		output := vpp.Vppctl("http cli client method post data %s fifo-size 4 header X-First:%s header X-Second:second header X-Last:last %s uri http://%s%s",
			body, value, options, address, target)
		AssertEqual(body, strings.TrimSpace(output))
	}
	AssertEqual(2, len(server.ReceivedRequests()))
}

func HttpCliClientLargeHeadersRejectedTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	server, address := httpCliTestServer(s)
	server.Start()
	defer server.Close()
	command := fmt.Sprintf("http cli client use-ptr header X-Large:%s uri http://%s/echo\n",
		strings.Repeat("x", 600*1024), address)
	AssertNil(vpp.Container.CreateFile("/tmp/http-cli-large-header.cli", command))
	output := vpp.Vppctl("exec /tmp/http-cli-large-header.cli")
	AssertContains(output, "CLI line error")
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(1, HttpStatTotal(stats, "local HTTP failures"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEmpty(server.ReceivedRequests())
	server.AppendHandlers(httpCliVerifyRequest("GET", "/echo", address, "", nil, true))
	output = vpp.Vppctl("http cli client uri http://%s/echo", address)
	AssertEmpty(strings.TrimSpace(output))
	AssertEqual(1, len(server.ReceivedRequests()))
}

func HttpCliServerEchoTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http cli server fifo-size 4 uri http://" + address)
	client := NewHttpClient(defaultHttpTimeout, false)
	defer client.CloseIdleConnections()
	for _, method := range []string{"GET", "POST", "PUT", "DELETE", "PATCH"} {
		for _, body := range []string{"", strings.Repeat("0123456789AbCdEf", 8*1024)} {
			request, err := http.NewRequest(method, "http://"+address+"/echo", bytes.NewBufferString(body))
			AssertNil(err)
			response, err := client.Do(request)
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			AssertHttpContentLength(response, int64(len(body)))
			data, err := io.ReadAll(response.Body)
			AssertNil(err)
			AssertNil(response.Body.Close())
			AssertEqual(body, string(data))
		}
	}
}

// Exercise the CLI server's echo routes and command policy through each HTTP version.
func httpMethodsServerTest(client *http.Client, address string) {
	defer client.CloseIdleConnections()
	for _, method := range []string{"HEAD", "OPTIONS", "DELETE", "PATCH", "GET"} {
		for _, body := range []string{"", strings.Repeat("method-body!", 12000)} {
			request, err := http.NewRequest(method, address+"/echo", strings.NewReader(body))
			AssertNil(err)
			response, err := client.Do(request)
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			data, err := io.ReadAll(response.Body)
			AssertNil(err)
			AssertNil(response.Body.Close())
			if method == "HEAD" {
				AssertEmpty(data)
				AssertHttpContentLength(response, int64(len(body)))
				AssertEqual(1, len(response.Header.Values("Content-Length")))
			} else if method == "OPTIONS" {
				AssertEmpty(data)
				AssertEqual("GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS", response.Header.Get("Allow"))
			} else {
				AssertEqual(body, string(data))
			}
		}
	}

	// Count unknown-length HEAD uploads across FIFO boundaries, including empty and large bodies.
	for _, size := range []int{4095, 4096, 4097, 144000, 0} {
		request, err := http.NewRequest("HEAD", address+"/echo",
			io.NopCloser(strings.NewReader(strings.Repeat("x", size))))
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		AssertHttpContentLength(response, int64(size))
		AssertEqual(1, len(response.Header.Values("Content-Length")))
		data, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertEmpty(data)
		AssertNil(response.Body.Close())
	}

	request, err := http.NewRequest("GET", address+"/show/version", nil)
	AssertNil(err)
	request.Header.Set("Accept", "text/plain")
	get, err := client.Do(request)
	AssertNil(err)
	AssertHttpStatus(get, http.StatusOK)
	body, err := io.ReadAll(get.Body)
	AssertNil(err)
	AssertNil(get.Body.Close())
	AssertNotEmpty(body)
	request, err = http.NewRequest("HEAD", address+"/show/version", nil)
	AssertNil(err)
	request.Header.Set("Accept", "text/plain")
	head, err := client.Do(request)
	AssertNil(err)
	AssertHttpStatus(head, http.StatusOK)
	AssertHttpContentLength(head, int64(len(body)))
	AssertEqual(1, len(head.Header.Values("Content-Length")))
	AssertEqual(get.Header.Get("Content-Type"), head.Header.Get("Content-Type"))
	body, err = io.ReadAll(head.Body)
	AssertNil(err)
	AssertEmpty(body)
	AssertNil(head.Body.Close())
	// HEAD of a streaming representation must finish without waiting for body bytes or EOF.
	for _, path := range []string{"/echo-stream", "/echo-stream-close", "/echo-stream-drain"} {
		request, err := http.NewRequest("HEAD", address+path, strings.NewReader("representation"))
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		AssertHttpHeaderNotPresent(response, "Content-Length")
		AssertEmpty(response.TransferEncoding)
		data, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertEmpty(data)
		AssertNil(response.Body.Close())
	}
	for _, path := range []string{"/", "/*", "/%2A", "/show/version", "/not-a-cli-command", "/echo", "/echo-stream", "/echo-stream-close", "/echo-stream-drain"} {
		request, err := http.NewRequest("OPTIONS", address+path, strings.NewReader("options body"))
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		allow := "GET, HEAD, OPTIONS"
		if strings.HasPrefix(path, "/echo") {
			allow = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"
		}
		AssertEqual(allow, response.Header.Get("Allow"))
		body, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertEmpty(body)
		AssertHttpContentLength(response, 0)
		AssertNil(response.Body.Close())
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		request, err := http.NewRequest(method, address+"/show/version", nil)
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusMethodNotAllowed)
		AssertEqual("GET, HEAD, OPTIONS", response.Header.Get("Allow"))
		AssertNil(response.Body.Close())
	}
}

func HttpCliOptionsStreamTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	client := NewHttpClient(defaultHttpTimeout, false)
	defer client.CloseIdleConnections()
	for _, path := range []string{"/show/version", "/echo", "/echo-stream"} {
		request, err := http.NewRequest("OPTIONS", "http://"+address+path,
			io.NopCloser(strings.NewReader(strings.Repeat("options-body", 12000))))
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		allow := "GET, HEAD, OPTIONS"
		if strings.HasPrefix(path, "/echo") {
			allow = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"
		}
		AssertEqual(allow, response.Header.Get("Allow"))
		AssertEqual(true, response.Close)
		AssertEmpty(response.TransferEncoding)
		body, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertEmpty(body)
		AssertNil(response.Body.Close())
	}
}

func HttpCliHeadStreamCleanupTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http cli server fifo-size 4 uri http://" + address)
	activeFifos := func() int {
		total := 0
		for _, line := range strings.Split(vpp.Vppctl("show segment-manager segments"), "\n") {
			if _, count, found := strings.Cut(line, "active fifos:"); found {
				value, err := strconv.Atoi(strings.TrimSpace(count))
				AssertNil(err)
				total += value
			}
		}
		return total
	}
	baselineSessions := vpp.Vppctl("show session")
	baselineFifos := activeFifos()
	for _, path := range []string{"/echo", "/echo-stream", "/echo-stream-close", "/echo-stream-drain", "/show/version", "/head-304", "/head-304-known"} {
		for _, body := range []string{"", strings.Repeat("head-stream!", 12000)} {
			By(fmt.Sprintf("chunked HEAD %s, upload bytes=%d", path, len(body)))
			func() {
				conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
				AssertNil(err)
				defer conn.Close()
				AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
				_, err = fmt.Fprintf(conn, "HEAD %s HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n", path)
				AssertNil(err)
				_, err = io.WriteString(conn, httpCliChunkedBody(body))
				AssertNil(err)
				reader := bufio.NewReader(conn)
				response, err := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
				AssertNil(err)
				status := http.StatusOK
				if strings.HasPrefix(path, "/head-304") {
					status = http.StatusNotModified
				}
				AssertHttpStatus(response, status)
				AssertEmpty(response.TransferEncoding)
				if path == "/echo" {
					AssertHttpContentLength(response, int64(len(body)))
				} else if path == "/head-304-known" {
					AssertHttpContentLength(response, 42)
				} else if strings.HasPrefix(path, "/echo-stream") || path == "/head-304" {
					AssertHttpHeaderNotPresent(response, "Content-Length")
				} else {
					AssertEqual(true, response.ContentLength > 0)
				}
				AssertNil(response.Body.Close())
				_, err = reader.ReadByte()
				AssertEqual(io.EOF, err, "streamed HEAD must close without body bytes")
			}()
		}
	}
	var sessions string
	var fifos int
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		sessions = vpp.Vppctl("show session")
		fifos = activeFifos()
		if sessions == baselineSessions && fifos == baselineFifos {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	AssertEqual(baselineSessions, sessions, "application and transport sessions must be released")
	AssertEqual(baselineFifos, fifos, "application and transport FIFOs must be released")
}

func HttpMethodsTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	httpMethodsServerTest(NewHttpClient(defaultHttpTimeout, false), "http://"+address)
}

func HttpMethodsFragmentedTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for _, method := range []string{"HEAD", "OPTIONS", "DELETE", "PATCH", "GET"} {
		line := method + " /echo HTTP/1.1\r\n"
		check := func(parts []string) {
			for _, part := range parts {
				_, err := io.WriteString(conn, part)
				AssertNil(err)
				time.Sleep(10 * time.Millisecond)
			}
			_, err := io.WriteString(conn, "Host: example.com\r\nContent-Length: 4\r\n\r\nping")
			AssertNil(err)
			AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
			response, err := http.ReadResponse(reader, &http.Request{Method: method})
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			body, err := io.ReadAll(response.Body)
			AssertNil(err)
			AssertNil(response.Body.Close())
			if method == "HEAD" || method == "OPTIONS" {
				AssertEmpty(body)
			} else {
				AssertEqual("ping", string(body))
			}
		}
		check([]string{line})
		for split := 1; split < len(line); split++ {
			check([]string{line[:split], line[split:]})
		}
		parts := make([]string, len(line))
		for i := range line {
			parts[i] = line[i : i+1]
		}
		check(parts)
	}
	// A preserved '*' reaches the CLI application's server-wide OPTIONS handler.
	_, err = io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err)
	response, err := http.ReadResponse(reader, nil)
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	AssertEqual("GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS", response.Header.Get("Allow"))
	AssertNil(response.Body.Close())
}

func HttpMethodsClientTest(s *Http1Suite) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Http)
	server := golangServer(address, "http")
	defer server.Close()
	for _, method := range []string{"HEAD", "OPTIONS", "DELETE", "PATCH"} {
		for i := 0; i < 2; i++ {
			expected := method
			server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
				AssertEqual(expected, r.Method)
				AssertEqual("/echo", r.URL.Path)
				body, err := io.ReadAll(r.Body)
				AssertNil(err)
				AssertEmpty(body)
				// A HEAD length describes GET data and must not cause a body wait.
				w.Header().Set("Content-Length", "4")
				if r.Method != "HEAD" {
					_, err = io.WriteString(w, "done")
					AssertNil(err)
				}
			})
		}
	}
	server.Start()
	for _, method := range []string{"HEAD", "OPTIONS", "DELETE", "PATCH"} {
		for _, options := range []string{"", "use-ptr"} {
			output := s.Containers.Vpp.VppInstance.Vppctl("http cli client method %s %s uri http://%s/echo",
				strings.ToLower(method), options, address)
			if method == "HEAD" {
				AssertEmpty(strings.TrimSpace(output))
			} else {
				AssertEqual("done", strings.TrimSpace(output))
			}
		}
	}
	AssertEqual(8, len(server.ReceivedRequests()))
}

type httpResponseTestCase struct {
	name, method, interim string
	finish                string
	headers               [][2]string
	body                  string
	fragmented, reject    bool
}

func httpResponseTestCases(group string) []httpResponseTestCase {
	var cases []httpResponseTestCase
	if group == "head-end" {
		for _, finish := range []string{"reset", "timeout", "data"} {
			item := httpResponseTestCase{name: "HEAD before " + finish,
				method: "HEAD", finish: finish, headers: [][2]string{{"content-length", "42"}}}
			if finish == "data" {
				item.body = "bad"
			}
			cases = append(cases, item)
		}
		return cases
	}
	if group == "interim" {
		for _, method := range []string{"HEAD", "GET"} {
			for _, interim := range []string{"100", "103"} {
				for _, fragmented := range []bool{false, true} {
					body := ""
					if method == "GET" {
						body = "final"
					}
					cases = append(cases, httpResponseTestCase{
						name:   fmt.Sprintf("%s interim=%s fragmented=%t", method, interim, fragmented),
						method: method, interim: interim, fragmented: fragmented, body: body,
						headers: [][2]string{{"content-length", "5"}, {"content-type", "text/plain"}},
					})
				}
			}
		}
		return cases
	}
	cases = append(cases, httpResponseTestCase{name: "HEAD without response headers", method: "HEAD"})
	// Apply the same numeric validation across versions, including decimal u64 overflow.
	for _, value := range []string{"absent", "0", "1", "4294967295", "4294967296", "18446744073709551614", "18446744073709551615", "", "x", "-1", "18446744073709551616"} {
		item := httpResponseTestCase{name: fmt.Sprintf("HEAD Content-Length=%q", value), method: "HEAD",
			reject:  value == "" || value == "x" || value == "-1" || value == "18446744073709551616",
			headers: [][2]string{{"content-type", "text/plain"}}}
		if value != "absent" {
			item.headers = append(item.headers, [2]string{"content-length", value})
		}
		cases = append(cases, item)
	}
	return cases
}

func httpResponseTestPassed(tc httpResponseTestCase, output string, wireErr error) bool {
	Log("case=%s reject=%t output=%q wire_error=%v", tc.name, tc.reject, output, wireErr)
	if wireErr != nil {
		return false
	}
	if tc.finish != "" {
		// HTTP inactivity and the CLI wait timer can expire in either order.
		failed := strings.Contains(output, "transport closed") ||
			(tc.finish == "timeout" && strings.Contains(output, "timeout"))
		return failed && !strings.Contains(output, "200 OK")
	}
	if tc.reject {
		return strings.Contains(output, "transport closed")
	}
	if tc.method == "HEAD" {
		length := "unknown"
		for _, header := range tc.headers {
			if header[0] == "content-length" {
				length = header[1]
			}
		}
		matched := false
		for _, line := range strings.Split(output, "\n") {
			if strings.TrimSpace(line) == "* representation length: "+length {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return strings.Contains(output, "200 OK") && !strings.Contains(output, "transport closed") &&
		!strings.Contains(output, "timeout") && (tc.body == "" || strings.Contains(output, tc.body))
}

func httpResponseTests(s *Http1Suite, group string) {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Http))
	AssertNil(err)
	defer listener.Close()
	var failures []string
	for _, tc := range httpResponseTestCases(group) {
		AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
		done, release := make(chan error, 1), make(chan struct{})
		go func() {
			done <- func() error {
				conn, err := listener.Accept()
				if err != nil {
					return err
				}
				defer conn.Close()
				if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
					return err
				}
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return err
				}
				if request.Method != tc.method {
					return fmt.Errorf("method %s, expected %s", request.Method, tc.method)
				}
				final := "HTTP/1.1 200 OK\r\n"
				for _, header := range tc.headers {
					final += header[0] + ": " + header[1] + "\r\n"
				}
				final += "\r\n" + tc.body
				interim := ""
				if tc.interim != "" {
					interim = "HTTP/1.1 " + tc.interim + " Interim\r\n\r\n"
				}
				if tc.fragmented {
					if _, err = io.WriteString(conn, interim); err != nil {
						return err
					}
					time.Sleep(100 * time.Millisecond)
					interim = ""
				}
				if _, err = io.WriteString(conn, interim+final); err != nil {
					return err
				}
				<-release
				return nil
			}()
		}()
		method := ""
		if tc.method == "HEAD" {
			method = "head"
		}
		output := s.Containers.Vpp.VppInstance.Vppctl("http client %s http1 verbose timeout 1 uri http://%s/test", method, listener.Addr().String())
		close(release)
		if !httpResponseTestPassed(tc, output, <-done) {
			failures = append(failures, tc.name)
		}
	}
	AssertEmpty(failures, "all response cases must satisfy framing and validation invariants")
}

func HttpInterimResponsesTest(s *Http1Suite) { httpResponseTests(s, "interim") }

func HttpHeadContentLengthTest(s *Http1Suite) { httpResponseTests(s, "length") }

func HttpHeadClientReuseTest(s *Http1Suite) {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Http))
	AssertNil(err)
	defer listener.Close()
	AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
				return err
			}
			reader := bufio.NewReader(conn)
			for i := 0; i < 2; i++ {
				request, err := http.ReadRequest(reader)
				if err != nil {
					return err
				}
				if request.Method != "HEAD" {
					return fmt.Errorf("expected HEAD, got %s", request.Method)
				}
				if _, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n"); err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	output := s.Containers.Vpp.VppInstance.Vppctl("http client head http1 repeat 2 timeout 1 uri http://%s/test", listener.Addr().String())
	Log(output)
	AssertNil(<-done)
	AssertContains(output, "2 request(s)")
}

func HttpClientPeerCloseTest(s *Http1Suite) {
	body := strings.Repeat("response", 4096)
	for _, tc := range []struct {
		name, options, response string
	}{
		{"HEAD with close", "head", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 42\r\n\r\n"},
		{"fixed-length with close", "", fmt.Sprintf("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nConnection: ClOsE\r\nContent-Length: %d\r\n\r\n%s", len(body), body)},
		{"HTTP/1.0 keep-alive", "", "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"},
	} {
		Log(tc.name)
		output := httpCliClientRawReply(s, "http client http1 repeat 2 fifo-size 4k timeout 5 "+tc.options, func(conn *net.TCPConn) error {
			_, err := io.WriteString(conn, tc.response)
			return err
		})
		AssertContains(output, "1 request(s)")
		AssertNotContains(output, "transport closed")
		AssertNotContains(output, "timeout")
	}
}

func HttpHeadResponseFramingTest(s *Http1Suite) {
	for _, metadata := range []string{"", "Content-Length: 0\r\n", "Content-Length: 1\r\n",
		"Content-Length: 18446744073709551615\r\n", "Transfer-Encoding: chunked\r\n"} {
		for _, fin := range []bool{false, true} {
			output := httpCliClientRawReply(s, "http cli client method head", func(conn *net.TCPConn) error {
				headers := "HTTP/1.1 200 OK\r\n" + metadata + "\r\n"
				if _, err := io.WriteString(conn, headers[:len(headers)-1]); err != nil {
					return err
				}
				time.Sleep(10 * time.Millisecond)
				if _, err := io.WriteString(conn, headers[len(headers)-1:]); err != nil {
					return err
				}
				if fin {
					return conn.CloseWrite()
				}
				return nil
			})
			AssertEmpty(strings.TrimSpace(output))
		}
	}
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	reader := bufio.NewReader(conn)
	upload := "xGET /show/version HTTP/1.1\r\nHost: example.com\r\n\r\n"
	largeUpload := strings.Repeat("x", 8193)
	for _, path := range []string{"/head-304", "/head-304-known"} {
		for _, tc := range []struct {
			body     string
			buffered int
		}{
			{"", 0},
			{upload, len(upload)},
			{upload, 0},
			{upload, 1},
			{upload, len(upload) - 1},
			{largeUpload, 4095},
			{largeUpload, 4096},
			{largeUpload, 4097},
		} {
			By(fmt.Sprintf("HEAD 304 %s, upload=%d, buffered=%d", path, len(tc.body), tc.buffered))
			AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
			_, err = fmt.Fprintf(conn, "HEAD %s HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", path, len(tc.body), tc.body[:tc.buffered])
			AssertNil(err)
			if tc.buffered < len(tc.body) {
				AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
				_, err = reader.Peek(1)
				var timeout net.Error
				AssertEqual(true, errors.As(err, &timeout) && timeout.Timeout(),
					"HEAD 304 must wait for the entire declared request body")
				AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
				_, err = io.WriteString(conn, tc.body[tc.buffered:])
				AssertNil(err)
			}
			response, err := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
			AssertNil(err)
			AssertHttpStatus(response, http.StatusNotModified)
			if path == "/head-304-known" {
				AssertEqual([]string{"42"}, response.Header.Values("Content-Length"))
			} else {
				AssertHttpHeaderNotPresent(response, "Content-Length")
			}
			AssertEmpty(response.TransferEncoding)
			AssertEqual(false, response.Close)
			AssertNil(response.Body.Close())
			_, err = io.WriteString(conn, "GET /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nping")
			AssertNil(err)
			response, err = http.ReadResponse(reader, nil)
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			body, err := io.ReadAll(response.Body)
			AssertNil(err)
			AssertEqual("ping", string(body), "a reused connection must have no HEAD body or chunk terminator")
			AssertNil(response.Body.Close())
		}
	}
	_, err = io.WriteString(conn, "HEAD /echo-stream HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err)
	response, err := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	AssertHttpHeaderNotPresent(response, "Content-Length")
	AssertEmpty(response.TransferEncoding)
	AssertNil(response.Body.Close())
	// A following response also proves there was no HEAD body or chunk terminator.
	_, err = io.WriteString(conn, "GET /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nping")
	AssertNil(err)
	response, err = http.ReadResponse(reader, nil)
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	body, err := io.ReadAll(response.Body)
	AssertNil(err)
	AssertEqual("ping", string(body))
	AssertNil(response.Body.Close())
	for _, representation := range []string{"", "x", strings.Repeat("metadata-only", 10000)} {
		_, err = fmt.Fprintf(conn, "HEAD /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", len(representation), representation)
		AssertNil(err)
		response, err = http.ReadResponse(reader, &http.Request{Method: "HEAD"})
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		AssertHttpContentLength(response, int64(len(representation)))
		AssertNil(response.Body.Close())
		_, err = io.WriteString(conn, "GET /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nping")
		AssertNil(err)
		response, err = http.ReadResponse(reader, nil)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		body, err = io.ReadAll(response.Body)
		AssertNil(err)
		AssertEqual("ping", string(body))
		AssertNil(response.Body.Close())
	}
	var commandLength int64
	for _, method := range []string{"GET", "HEAD"} {
		for _, path := range []string{"/echo-stream", "/echo-stream-close", "/echo-stream-drain"} {
			By(fmt.Sprintf("reuse after HEAD %s for %s /show/version", path, method))
			_, err = fmt.Fprintf(conn, "HEAD %s HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nping", path)
			AssertNil(err)
			response, err = http.ReadResponse(reader, &http.Request{Method: "HEAD"})
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			AssertHttpHeaderNotPresent(response, "Content-Length")
			AssertEmpty(response.TransferEncoding)
			AssertEqual(false, response.Close)
			AssertNil(response.Body.Close())
			_, err = fmt.Fprintf(conn, "%s /show/version HTTP/1.1\r\nHost: example.com\r\nAccept: text/plain\r\n\r\n", method)
			AssertNil(err)
			response, err = http.ReadResponse(reader, &http.Request{Method: method})
			AssertNil(err)
			AssertHttpStatus(response, http.StatusOK)
			AssertEmpty(response.TransferEncoding)
			AssertEqual(false, response.Close)
			body, err = io.ReadAll(response.Body)
			AssertNil(err)
			AssertNil(response.Body.Close())
			if method == "GET" {
				AssertNotEmpty(body)
				commandLength = int64(len(body))
			} else {
				AssertEmpty(body)
			}
			AssertHttpContentLength(response, commandLength)
		}
	}
}

func httpMethodsClientHandler(version int, observed chan<- string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer GinkgoRecover()
		AssertEqual(version, r.ProtoMajor)
		AssertEqual("/echo", r.URL.Path)
		body, err := io.ReadAll(r.Body)
		AssertNil(err)
		observed <- r.Method + ":" + string(body)
		w.Header().Set("Content-Length", "4")
		if r.Method != "HEAD" {
			_, err = io.WriteString(w, "done")
			AssertNil(err)
		}
	})
}

func httpMethodsClientRun(vpp *VppInstance, address, options string, observed <-chan string) {
	for _, method := range []string{"HEAD", "OPTIONS", "DELETE", "PATCH"} {
		for _, body := range []string{"", "payload"} {
			if method == "HEAD" && body != "" {
				continue
			}
			for _, dataType := range []string{"", "use-ptr"} {
				data := ""
				if body != "" {
					data = "data " + body
				}
				output := vpp.Vppctl("http cli client method %s %s %s %s uri https://%s/echo",
					strings.ToLower(method), dataType, options, data, address)
				if method == "HEAD" {
					AssertEmpty(strings.TrimSpace(output))
				} else {
					AssertEqual("done", strings.TrimSpace(output))
				}
				select {
				case received := <-observed:
					AssertEqual(method+":"+body, received)
				case <-time.After(defaultHttpTimeout):
					Fail("server did not receive method " + method)
				}
			}
		}
	}
}

// Streaming bodies deliberately advertise no body length to the transport.
func httpCliClientStreamTest(s *Http1Suite, method, body, options string, secure bool) {
	vpp := s.Containers.Vpp.VppInstance
	file := "/tmp/http-cli-stream.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Http)
	protocol := "http"
	if secure {
		protocol = "https"
	}
	server := golangServer(address, protocol)
	server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
		AssertEqual(method, r.Method)
		AssertEqual("/echo", r.URL.Path)
		AssertEqual(address, r.Host)
		AssertEqual("http_cli_client", r.UserAgent())
		AssertEqual("stream", r.Header.Get("X-Test"))
		AssertEqual([]string{"chunked"}, r.TransferEncoding)
		AssertEqual(int64(-1), r.ContentLength)
		AssertEmpty(r.Header.Get("Content-Length"))
		AssertEqual(true, r.Close)
		started := time.Now()
		data, err := io.ReadAll(r.Body)
		AssertNil(err)
		AssertEqual(body, string(data))
		AssertEmpty(r.Trailer)
		if strings.Contains(options, "tx-delay") {
			AssertEqual(true, time.Since(started) >= 20*time.Millisecond)
		}
		// A response body larger than the app FIFO also verifies RX after shutdown.
		reply := "stream-complete:" + body
		w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		_, err = io.WriteString(w, reply)
		AssertNil(err)
	})
	server.Start()
	defer server.Close()
	output := vpp.Vppctl("http cli client stream method %s file %s fifo-size 4 header X-Test:stream %s uri %s://%s/echo",
		strings.ToLower(method), file, options, protocol, address)
	AssertEqual("stream-complete:"+body, strings.TrimSpace(output))
	AssertEqual(1, len(server.ReceivedRequests()))
}

func HttpCliClientStreamGetTest(s *Http1Suite) {
	httpCliClientStreamTest(s, "GET", strings.Repeat("stream-get-body!", 8192), "", false)
}

func HttpCliClientStreamPostTest(s *Http1Suite) {
	httpCliClientStreamTest(s, "POST", strings.Repeat("stream-post-body", 8192), "", false)
}

func HttpCliClientStreamPutTest(s *Http1Suite) {
	httpCliClientStreamTest(s, "PUT", strings.Repeat("stream-put-body!", 8192), "", false)
}

func HttpCliClientStreamEmptyTest(s *Http1Suite) {
	for _, method := range []string{"GET", "POST", "PUT"} {
		for _, options := range []string{"", "eof-after-drain"} {
			httpCliClientStreamTest(s, method, "", options, false)
		}
	}
}

func HttpCliClientStreamDrainTest(s *Http1Suite) {
	httpCliClientStreamTest(s, "POST", strings.Repeat("delayed-stream!", 8192),
		"eof-after-drain tx-delay 0.01", false)
}

func HttpCliClientStreamTlsTest(s *Http1Suite) {
	httpCliClientStreamTest(s, "POST", strings.Repeat("tls-stream-body!", 8192), "eof-after-drain", true)
}

func HttpCliClientStreamCloseTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	for _, body := range []string{"", strings.Repeat("close-stream!", 8192)} {
		AssertNil(vpp.Container.CreateFile("/tmp/http-cli-stream-close.txt", body))
		server, address := httpCliTestServer(s)
		received := make(chan struct{})
		server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
			AssertEqual([]string{"chunked"}, r.TransferEncoding)
			data, err := io.ReadAll(r.Body)
			AssertNil(err)
			AssertEqual(body, string(data))
			close(received)
			w.Header().Set("Content-Length", "0")
		})
		server.Start()
		output := vpp.Vppctl("http cli client stream close-after-tx method put file /tmp/http-cli-stream-close.txt fifo-size 4 uri http://%s/echo", address)
		AssertContains(output, "transport closed")
		select {
		case <-received:
		case <-time.After(defaultHttpTimeout):
			AssertEqual(true, false, "server did not receive the complete stream")
		}
		server.Close()
	}
}

func HttpCliClientStreamEarlyResponseTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	AssertNil(vpp.Container.CreateFile("/tmp/http-cli-stream-reject.txt", strings.Repeat("x", 1024*1024)))
	server, address := httpCliTestServer(s)
	server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
		AssertEqual([]string{"chunked"}, r.TransferEncoding)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		w.(http.Flusher).Flush()
	})
	server.Start()
	defer server.Close()
	output := vpp.Vppctl("http cli client stream method post file /tmp/http-cli-stream-reject.txt fifo-size 4 tx-delay 0.01 uri http://%s/echo", address)
	AssertContains(output, "request failed, response code: 413")
}

// An early response abandons the upload without marking the HTTP connection
// closed. FIN must still reach the app after a truncated response is drained.
func HttpCliClientEarlyResponseFinTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	upload := strings.Repeat("x", 1024*1024)
	file := "/tmp/http-cli-early-response.txt"
	AssertNil(vpp.Container.CreateFile(file, upload))
	var responseBytes, completed, aborted int
	for _, stream := range []bool{false, true} {
		for _, body := range []string{"", "early-response", strings.Repeat("response!", 2048)} {
			for _, missing := range []int{0, 1} {
				for _, fragmented := range []bool{false, true} {
					Log("early response: stream=%t, body=%d, missing=%d, fragmented=%t",
						stream, len(body), missing, fragmented)
					func() {
						listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Http))
						AssertNil(err)
						defer listener.Close()
						AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
						finished := make(chan error, 1)
						clientFinished := make(chan struct{})
						go func() {
							finished <- func() error {
								conn, err := listener.Accept()
								if err != nil {
									return err
								}
								defer conn.Close()
								if err = conn.(*net.TCPConn).SetReadBuffer(4096); err != nil {
									return err
								}
								if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
									return err
								}
								reader := bufio.NewReader(conn)
								request, err := http.ReadRequest(reader)
								if err != nil {
									return err
								}
								if stream && (len(request.TransferEncoding) != 1 || request.TransferEncoding[0] != "chunked") {
									return fmt.Errorf("expected a streamed upload, got %v", request.TransferEncoding)
								}
								if !stream && request.ContentLength != int64(len(upload)) {
									return fmt.Errorf("unexpected upload length %d", request.ContentLength)
								}
								headers := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body)+missing)
								parts := []string{headers + body}
								if fragmented {
									parts = []string{"HTTP/1.1 200 OK\r\nContent-Len",
										fmt.Sprintf("gth: %d\r\n\r\n", len(body)+missing) + body[:len(body)/2]}
									if len(body) != 0 {
										parts = append(parts, body[len(body)/2:])
									}
								}
								// Respond before consuming the request body. Keep the read
								// direction open after FIN to avoid resetting unread uploads.
								for i, part := range parts {
									if _, err = io.WriteString(conn, part); err != nil {
										return err
									}
									if i < len(parts)-1 {
										time.Sleep(100 * time.Millisecond)
									}
								}
								if err = conn.(*net.TCPConn).CloseWrite(); err != nil {
									return err
								}
								// Drain while the client handles FIN, then stop cleanup
								// independently of upload-side TCP completion.
								go func() {
									<-clientFinished
									conn.Close()
								}()
								n, err := io.Copy(io.Discard, reader)
								if err != nil && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, net.ErrClosed) {
									return err
								}
								if n >= int64(len(upload)) {
									return fmt.Errorf("response did not interrupt the upload: received %d bytes", n)
								}
								return nil
							}()
						}()
						options := ""
						if stream {
							options = "stream tx-delay 0.01"
						}
						started := time.Now()
						output := vpp.Vppctl("http cli client %s method post file %s fifo-size 4 uri http://%s/test",
							options, file, listener.Addr().String())
						elapsed := time.Since(started)
						close(clientFinished)
						AssertNil(<-finished)
						AssertNotContains(output, "timeout")
						AssertEqual(true, elapsed < defaultHttpTimeout/2, "FIN must close the reply before its timeout")
						if missing != 0 {
							AssertContains(output, "transport closed")
							aborted++
						} else {
							AssertEqual(body, strings.TrimSpace(output))
							if len(body) != 0 {
								completed++
							}
						}
						responseBytes += len(body)
					}()
				}
			}
		}
	}
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(0, HttpStatTotal(stats, "connections timeout"), stats)
	AssertEqual(responseBytes, HttpStatTotal(stats, "response body bytes received"), stats)
	AssertEqual(completed, HttpStatTotal(stats, "completed response bodies received"), stats)
	AssertEqual(aborted, HttpStatTotal(stats, "aborted response bodies received"), stats)
}

func HttpCliClientInterimUploadTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	upload := strings.Repeat("interim-upload!", 131072)
	file := "/tmp/http-cli-interim-upload.txt"
	AssertNil(vpp.Container.CreateFile(file, upload))
	continueResponse := "HTTP/1.1 100 Continue\r\n\r\n"
	hints := "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n"
	byteParts := strings.Split(hints, "")
	for _, options := range []string{"", "use-ptr", "stream tx-delay 0.001", "stream eof-after-drain tx-delay 0.001"} {
		for _, tc := range []struct {
			name   string
			parts  []string
			finish string
			want   string
		}{
			{"hints", []string{hints}, "", "complete"},
			{"continue", []string{continueResponse}, "", "complete"},
			{"coalesced", []string{continueResponse + hints}, "", "complete"},
			{"separate", []string{continueResponse, hints}, "", "complete"},
			{"fragmented", []string{"HTTP/1.1 10", "3 Early Hints\r", "\nLink: </style", ".css>\r\n\r", "\n"}, "", "complete"},
			{"bytewise", byteParts, "", "complete"},
			{"fin", []string{hints}, "fin", "transport closed"},
			{"status-fin", []string{hints + "HTTP/1.1 10"}, "fin", "transport closed"},
			{"headers-fin", []string{"HTTP/1.1 103 Early Hints\r\nLink:"}, "fin", "transport closed"},
			{"reset", []string{hints}, "reset", "transport closed"},
			{"malformed", []string{hints + "HTTP/1.1 103 Early Hints\r\nbad\r\n\r\n"}, "drain", "transport closed"},
			{"reject", []string{hints + "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n"}, "drain", "413"},
			{"reject-fragmented", []string{hints, "HTTP/1.1 413 Content Too Large\r\nContent-Len", "gth: 0\r\n\r\n"}, "drain", "413"},
		} {
			Log("interim upload: options=%q, response=%s", options, tc.name)
			func() {
				listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), "0"))
				AssertNil(err)
				defer listener.Close()
				AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
				finished := make(chan error, 1)
				clientFinished := make(chan struct{})
				go func() {
					finished <- func() error {
						conn, err := listener.Accept()
						if err != nil {
							return err
						}
						defer conn.Close()
						tcp := conn.(*net.TCPConn)
						if err = tcp.SetReadBuffer(4096); err != nil {
							return err
						}
						if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
							return err
						}
						reader := bufio.NewReader(conn)
						request, err := http.ReadRequest(reader)
						if err != nil {
							return err
						}
						if strings.Contains(options, "stream") {
							if len(request.TransferEncoding) != 1 || request.TransferEncoding[0] != "chunked" {
								return fmt.Errorf("expected chunked upload, got %v", request.TransferEncoding)
							}
						} else if request.ContentLength != int64(len(upload)) {
							return fmt.Errorf("unexpected upload length %d", request.ContentLength)
						}
						// Keep the receive window small until the client processes the interim response.
						for _, part := range tc.parts {
							if _, err = io.WriteString(conn, part); err != nil {
								return err
							}
							time.Sleep(5 * time.Millisecond)
						}
						time.Sleep(25 * time.Millisecond)
						if tc.finish == "reset" {
							return tcp.SetLinger(0)
						}
						if tc.finish == "fin" {
							if err = tcp.CloseWrite(); err != nil {
								return err
							}
						}
						if err = tcp.SetReadBuffer(1024 * 1024); err != nil {
							return err
						}
						if tc.finish != "" {
							go func() {
								<-clientFinished
								conn.Close()
							}()
							n, err := io.Copy(io.Discard, reader)
							if err != nil && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, net.ErrClosed) {
								return err
							}
							if n >= int64(len(upload)) {
								return fmt.Errorf("failure did not interrupt upload: received %d bytes", n)
							}
							return nil
						}
						data, err := io.ReadAll(request.Body)
						if err != nil {
							return fmt.Errorf("upload after interim response: received %d bytes: %w", len(data), err)
						}
						if string(data) != upload {
							return fmt.Errorf("upload after interim response differs: received %d bytes", len(data))
						}
						_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ncomplete")
						return err
					}()
				}()
				output := vpp.Vppctl("http cli client %s method post file %s fifo-size 4 uri http://%s/test",
					options, file, listener.Addr().String())
				close(clientFinished)
				AssertNil(<-finished)
				AssertNotContains(output, "timeout")
				if tc.finish == "" {
					AssertEqual(tc.want, strings.TrimSpace(output))
				} else {
					AssertContains(output, tc.want)
				}
			}()
		}
	}
}

func HttpCliClientStreamWireTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Http)
	listener, err := net.Listen("tcp", address)
	AssertNil(err)
	defer listener.Close()
	finished := make(chan error, 1)
	body := strings.Repeat("wire-stream!", 8192)
	AssertNil(vpp.Container.CreateFile("/tmp/http-cli-stream-wire.txt", body))
	go func() {
		finished <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
				return err
			}
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil {
				return err
			}
			data, err := io.ReadAll(request.Body)
			if err != nil {
				return err
			}
			if string(data) != body {
				return fmt.Errorf("streamed request body differs")
			}
			if _, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"); err != nil {
				return err
			}
			// Extra terminal chunks must not appear after the decoded body.
			if b, err := reader.ReadByte(); err != io.EOF {
				return fmt.Errorf("expected connection EOF after request, got %q, %v", b, err)
			}
			return nil
		}()
	}()
	output := vpp.Vppctl("http cli client stream method put file /tmp/http-cli-stream-wire.txt fifo-size 4 uri http://%s/echo", address)
	AssertEqual("OK", strings.TrimSpace(output))
	AssertNil(<-finished)
}

// Keep the peer open after the response and check that the client closes without sending more data.
func httpCliClientRawReply(s *Http1Suite, command string, reply func(*net.TCPConn) error) string {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Http))
	AssertNil(err)
	defer listener.Close()
	AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		defer close(finished)
		finished <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
				return err
			}
			reader := bufio.NewReader(conn)
			request, err := http.ReadRequest(reader)
			if err != nil {
				return err
			}
			if _, err = io.Copy(io.Discard, request.Body); err != nil {
				return err
			}
			if err = reply(conn.(*net.TCPConn)); err != nil {
				return err
			}
			if b, err := reader.ReadByte(); err != io.EOF {
				return fmt.Errorf("expected client EOF, got %q, %v", b, err)
			}
			return nil
		}()
	}()
	output := s.Containers.Vpp.VppInstance.Vppctl("%s uri http://%s/test", command, listener.Addr().String())
	AssertNil(<-finished)
	return output
}

const httpCliChunkedResponseHeaders = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n"

func HttpCliClientChunkedTest(s *Http1Suite) {
	for _, method := range []string{"get", "post", "put"} {
		for _, body := range []string{"", "small-response", strings.Repeat("chunked-response!", 8192)} {
			output := httpCliClientRawReply(s, "http cli client fifo-size 4 data request method "+method, func(conn *net.TCPConn) error {
				_, err := io.WriteString(conn, httpCliChunkedResponseHeaders+httpCliChunkedBody(body))
				return err
			})
			AssertEqual(body, strings.TrimSpace(output))
		}
	}
}

func HttpCliClientChunkedFragmentedTest(s *Http1Suite) {
	output := httpCliClientRawReply(s, "http cli client fifo-size 4", func(conn *net.TCPConn) error {
		if _, err := io.WriteString(conn, httpCliChunkedResponseHeaders); err != nil {
			return err
		}
		for _, b := range []byte("3;ext=token;quoted=\"a\\\"b\"\r\none\r\n3\r\ntwo\r\n0;end=yes\r\nX-Trailer: discarded\r\n\r\n") {
			if _, err := conn.Write([]byte{b}); err != nil {
				return err
			}
			time.Sleep(time.Millisecond)
		}
		return nil
	})
	AssertEqual("onetwo", strings.TrimSpace(output))
}

func HttpCliClientChunkedTrailersTest(s *Http1Suite) {
	output := httpCliClientRawReply(s, "http cli client fifo-size 4", func(conn *net.TCPConn) error {
		if _, err := io.WriteString(conn, httpCliChunkedResponseHeaders+"2\r\nOK\r\n0\r\nX-Trailer: discarded\r\n"); err != nil {
			return err
		}
		// Neither zero chunk nor trailer field completes the message
		if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			return err
		}
		var b [1]byte
		if _, err := conn.Read(b[:]); err == nil {
			return fmt.Errorf("client sent data before trailer completion")
		} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			return fmt.Errorf("client closed before trailer completion: %v", err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
			return err
		}
		_, err := io.WriteString(conn, "\r\n")
		return err
	})
	AssertEqual("OK", strings.TrimSpace(output))
}

func HttpCliClientChunkedBackpressureTest(s *Http1Suite) {
	body := strings.Repeat("backpressure-response!", 128*1024)
	for _, fifoSize := range []string{"4", "1024"} {
		output := httpCliClientRawReply(s, "http cli client fifo-size "+fifoSize, func(conn *net.TCPConn) error {
			_, err := io.WriteString(conn, httpCliChunkedResponseHeaders+httpCliChunkedBody(body))
			return err
		})
		AssertEqual(body, strings.TrimSpace(output))
	}
}

func HttpCliClientChunkedHalfCloseTest(s *Http1Suite) {
	for _, body := range []string{"", strings.Repeat("pending-at-fin!", 8192)} {
		output := httpCliClientRawReply(s, "http cli client fifo-size 4", func(conn *net.TCPConn) error {
			if _, err := io.WriteString(conn, httpCliChunkedResponseHeaders+httpCliChunkedBody(body)); err != nil {
				return err
			}
			return conn.CloseWrite()
		})
		AssertEqual(body, strings.TrimSpace(output))
	}
}

func HttpCliClientChunkedBadFramingTest(s *Http1Suite) {
	for _, body := range []string{
		"g\r\n", "10000000000000000\r\n", "1\r\nx!", "0\r\nBad Trailer\r\n\r\n",
		"1;" + strings.Repeat("x", 8192) + "\r\n",
		"", "1\r\n", "1\r\nx", "1\r\nx\r\n", "0\r\n", "0\r\nX: y\r\n",
		fmt.Sprintf("%x\r\n%s", 128*1024+1, strings.Repeat("x", 128*1024)),
	} {
		for _, command := range []string{"http cli client fifo-size 4", "http client fifo-size 4k verbose"} {
			output := httpCliClientRawReply(s, command, func(conn *net.TCPConn) error {
				if _, err := io.WriteString(conn, httpCliChunkedResponseHeaders+body); err != nil {
					return err
				}
				return conn.CloseWrite()
			})
			AssertContains(strings.ToLower(output), "transport closed")
		}
	}
}

func HttpCliClientChunkedHeadersTest(s *Http1Suite) {
	for _, headers := range []string{
		"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n",
		"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
		"Transfer-Encoding: gzip\r\n", "Transfer-Encoding: gzip, chunked\r\n",
		"Transfer-Encoding: chunked, gzip\r\n", "Transfer-Encoding: chunked, chunked\r\n",
	} {
		output := httpCliClientRawReply(s, "http cli client", func(conn *net.TCPConn) error {
			_, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n"+headers+"\r\n0\r\n\r\n")
			return err
		})
		AssertContains(output, "transport closed")
	}
	for _, status := range []string{"HTTP/1.0 200 OK", "HTTP/1.1 200 OK", "HTTP/1.1 204 No Content", "HTTP/1.1 304 Not Modified"} {
		output := httpCliClientRawReply(s, "http cli client", func(conn *net.TCPConn) error {
			body := ""
			if strings.Contains(status, "200") {
				body = httpCliChunkedBody("OK")
			}
			_, err := io.WriteString(conn, status+"\r\ntRaNsFeR-EnCoDiNg:\tChUnKeD \t\r\n\r\n"+body)
			return err
		})
		switch status {
		case "HTTP/1.0 200 OK":
			AssertContains(output, "transport closed")
		case "HTTP/1.1 200 OK":
			AssertEqual("OK", strings.TrimSpace(output))
		default:
			AssertContains(output, "request failed, response code: "+status[9:12])
		}
	}
}

func HttpCliClientChunkedTlsTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("tls-chunked!", 8192)
	AssertNil(vpp.Container.CreateFile("/tmp/http-cli-chunked-tls.txt", body))
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Https)
	server := golangServer(address, "https")
	server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
		AssertEqual([]string{"chunked"}, r.TransferEncoding)
		data, err := io.ReadAll(r.Body)
		AssertNil(err)
		AssertEqual(body, string(data))
		w.Header().Set("Content-Type", "text/plain")
		w.(http.Flusher).Flush()
		_, err = w.Write(data)
		AssertNil(err)
	})
	server.Start()
	defer server.Close()
	output := vpp.Vppctl("http cli client stream method put file /tmp/http-cli-chunked-tls.txt fifo-size 4 uri https://%s/test", address)
	AssertEqual(body, strings.TrimSpace(output))
}

func HttpCliClientChunkedEarlyResponseTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	AssertNil(vpp.Container.CreateFile("/tmp/http-cli-chunked-reject.txt", strings.Repeat("x", 1024*1024)))
	server, address := httpCliTestServer(s)
	body := strings.Repeat("rejected!", 1024)
	finished := make(chan error, 1)
	server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
		// Hijack to respond before consuming the unfinished request body.
		conn, _, err := w.(http.Hijacker).Hijack()
		AssertNil(err)
		defer conn.Close()
		AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		_, err = io.WriteString(conn, "HTTP/1.1 413 Content Too Large\r\nTransfer-Encoding: chunked\r\n\r\n")
		AssertNil(err)
		time.Sleep(100 * time.Millisecond)
		_, err = io.WriteString(conn, httpCliChunkedBody(body))
		AssertNil(err)
		// Drain the abandoned upload until the client receives the response and
		// closes. Closing with unread TCP data could reset the response instead.
		_, err = io.Copy(io.Discard, conn)
		finished <- err
	})
	server.Start()
	defer server.Close()
	output := vpp.Vppctl("http cli client stream method post file /tmp/http-cli-chunked-reject.txt fifo-size 4 tx-delay 0.01 uri http://%s/test", address)
	AssertEqual(body, strings.TrimSpace(output))
	AssertNil(<-finished)
}

func httpCliServerStreamResponse(address, target, method, body string, backpressure bool) {
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	if backpressure {
		AssertNil(conn.(*net.TCPConn).SetReadBuffer(4096))
	}
	request, err := http.NewRequest(method, "http://"+address+target, strings.NewReader(body))
	AssertNil(err)
	AssertNil(request.Write(conn))
	if backpressure {
		// Let the response fill the transport FIFO before the peer starts reading.
		time.Sleep(100 * time.Millisecond)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, request)
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	AssertEqual([]string{"chunked"}, response.TransferEncoding)
	AssertEqual(int64(-1), response.ContentLength)
	AssertEmpty(response.Header.Get("Content-Length"))
	AssertEqual(true, response.Close)
	data, err := io.ReadAll(response.Body)
	AssertNil(err)
	AssertEqual(body, string(data))
	AssertEmpty(response.Trailer)
	AssertNil(response.Body.Close())
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err, "response must end once, followed by connection close")
}

func HttpCliServerStreamTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, method := range []string{"GET", "POST", "PUT"} {
		for _, body := range []string{"", "small-stream", strings.Repeat("response-stream!", 8192)} {
			httpCliServerStreamResponse(address, "/echo-stream", method, body, false)
		}
	}
}

func HttpCliServerStreamCloseTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, body := range []string{"", "small-stream", strings.Repeat("response-close!", 8192)} {
		httpCliServerStreamResponse(address, "/echo-stream-close", "POST", body, false)
	}
}

func HttpCliServerStreamDrainTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, body := range []string{"", "small-stream", strings.Repeat("response-drain!", 8192)} {
		httpCliServerStreamResponse(address, "/echo-stream-drain", "POST", body, false)
	}
}

func HttpCliServerStreamBackpressureTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, target := range []string{"/echo-stream", "/echo-stream-drain"} {
		httpCliServerStreamResponse(address, target, "PUT", strings.Repeat("backpressure!", 128*1024), true)
	}
}

func HttpCliServerStreamTlsTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Https)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server http1-only fifo-size 4 uri https://" + address)
	body := strings.Repeat("tls-response!", 8192)
	client := NewHttpClient(defaultHttpTimeout, false)
	defer client.CloseIdleConnections()
	request, err := http.NewRequest("POST", "https://"+address+"/echo-stream", strings.NewReader(body))
	AssertNil(err)
	response, err := client.Do(request)
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	AssertEqual([]string{"chunked"}, response.TransferEncoding)
	AssertEqual(int64(-1), response.ContentLength)
	data, err := io.ReadAll(response.Body)
	AssertNil(err)
	AssertNil(response.Body.Close())
	AssertEqual(body, string(data))
}

func httpCliChunkedBody(body string) string {
	if body == "" {
		return "0\r\n\r\n"
	}
	return fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)
}

func httpCliChunkedConnect(address, method, target, headers, body string) (net.Conn, *bufio.Reader) {
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	request := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n%s", method, target, address, headers, body)
	n, err := io.WriteString(conn, request)
	AssertNil(err)
	AssertEqual(len(request), n)
	return conn, bufio.NewReader(conn)
}

func httpCliChunkedReply(conn net.Conn, reader *bufio.Reader, method, body string, status int, streaming bool) {
	response, err := http.ReadResponse(reader, &http.Request{Method: method})
	AssertNil(err)
	AssertHttpStatus(response, status)
	AssertEqual(true, response.Close)
	if streaming {
		AssertEqual([]string{"chunked"}, response.TransferEncoding)
	} else {
		AssertEmpty(response.TransferEncoding)
		AssertEqual(int64(len(body)), response.ContentLength)
	}
	data, err := io.ReadAll(response.Body)
	AssertNil(err)
	AssertEqual(body, string(data))
	AssertEmpty(response.Trailer)
	AssertNil(response.Body.Close())
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err, "chunked request must permit exactly one response before closing")
	AssertNil(conn.Close())
}

func HttpCliServerChunkedTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, method := range []string{"GET", "POST", "PUT"} {
		for _, target := range []string{"/echo", "/echo-stream"} {
			for _, body := range []string{"", "small body", strings.Repeat("chunked-body!", 8192)} {
				Log(method, " ", target, " chunked request, body length ", len(body))
				conn, reader := httpCliChunkedConnect(address, method, target, "Transfer-Encoding: chunked\r\n", httpCliChunkedBody(body))
				defer conn.Close()
				httpCliChunkedReply(conn, reader, method, body, http.StatusOK, target != "/echo")
			}
		}
	}
	// Following must not become another request on the same connection
	conn, reader := httpCliChunkedConnect(address, "GET", "/echo", "tRaNsFeR-EnCoDiNg: \tChUnKeD \t\r\n",
		httpCliChunkedBody("first")+"GET /echo HTTP/1.1\r\nHost: "+address+"\r\n\r\n")
	defer conn.Close()
	httpCliChunkedReply(conn, reader, "GET", "first", http.StatusOK, false)
}

func HttpCliServerChunkedFragmentedTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	wire := "3;foo=\"a\\\";b\"\r\na\x00b\r\nA\r\n0123456789\r\n000;end\r\nX-Test: value\r\nOther:\r\n\r\n"
	conn, reader := httpCliChunkedConnect(address, "PUT", "/echo", "Transfer-Encoding: chunked\r\n", "")
	defer conn.Close()
	for i := range len(wire) {
		_, err := io.WriteString(conn, wire[i:i+1])
		AssertNil(err)
		time.Sleep(time.Millisecond)
	}
	httpCliChunkedReply(conn, reader, "PUT", "a\x00b0123456789", http.StatusOK, false)
}

func HttpCliServerChunkedTrailersTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	request := fmt.Sprintf("POST /echo HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n"+
		"3\r\nabc\r\n0;ignored=yes\r\nX-Checksum: discarded\r\n", address)
	_, err = io.WriteString(conn, request)
	AssertNil(err)
	// The relative sequence number includes the SYN. An empty RX FIFO then
	// confirms HTTP consumed the trailer prefix before checking for completion.
	awaitHTTP1CLI(vpp, defaultHttpTimeout, And(
		ContainSubstring(fmt.Sprintf(" rcv_nxt %d ", 1+len(request))),
		ContainSubstring("Rx fifo: cursize 0 ")),
		"show session tcp %s->%s", address, conn.LocalAddr())

	reader := bufio.NewReader(conn)
	AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
	_, err = reader.ReadByte()
	netErr, ok := err.(net.Error)
	AssertEqual(true, ok && netErr.Timeout(), "response arrived before the final empty trailer line")
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(0, HttpStatTotal(stats, "completed request bodies received"), stats)
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = io.WriteString(conn, "\r\n")
	AssertNil(err)
	httpCliChunkedReply(conn, reader, "POST", "abc", http.StatusOK, false)
	stats = vpp.Vppctl("show http stats version 1")
	AssertEqual(3, HttpStatTotal(stats, "request body bytes received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "completed request bodies received"), stats)
}

func HttpCliServerChunkedBackpressureTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	body := strings.Repeat("backpressure\x00\r\n", 128*1024)
	for _, target := range []string{"/echo", "/echo-stream", "/echo-stream-drain", "/echo-stream-close"} {
		conn, reader := httpCliChunkedConnect(address, "POST", target, "Transfer-Encoding: chunked\r\n", httpCliChunkedBody(body))
		defer conn.Close()
		httpCliChunkedReply(conn, reader, "POST", body, http.StatusOK, target != "/echo")
	}
}

func HttpCliServerChunkedHalfCloseTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, body := range []string{"", "body before FIN", strings.Repeat("fin-with-pending-data!", 8192)} {
		conn, reader := httpCliChunkedConnect(address, "PUT", "/echo", "Transfer-Encoding: chunked\r\n", httpCliChunkedBody(body))
		defer conn.Close()
		AssertNil(conn.(*net.TCPConn).CloseWrite())
		httpCliChunkedReply(conn, reader, "PUT", body, http.StatusOK, false)
	}
}

func httpCliServerChunkedCurlTest(s *Http1Suite, upload bool) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	body := strings.Repeat("curl-interop\x00\r\n!", 8192)
	file := "/tmp/http-cli-curl-body.bin"
	method, target := "GET", "/echo-stream"
	options := "--request=GET --data-binary=@" + file
	if upload {
		method, target = "PUT", "/echo"
		options = "--header=Transfer-Encoding:chunked --upload-file=" + file
	}

	curl := s.Containers.Curl
	curl.ExtraRunningArgs = "curl --http1.1 --verbose --silent --show-error --fail --max-time 10 " +
		"--noproxy * --header=Expect: --write-out=HTTP_STATUS:%{http_code};CURL_EXIT:%{exitcode} " +
		options + " http://" + address + target
	AssertNil(curl.Create())
	AssertNil(curl.CreateFile(file, body))
	AssertNil(curl.Start())
	output, trace := curl.GetOutput()
	Log(trace)
	AssertEqual(body+"HTTP_STATUS:200;CURL_EXIT:0", output)
	AssertContains(trace, "> "+method+" "+target+" HTTP/1.1")
	AssertContains(trace, "< HTTP/1.1 200 OK")
	headers := strings.ReplaceAll(trace, " ", "")
	AssertContains(headers, "<Connection:close")
	AssertNotContains(headers, ">Expect:")
	if upload {
		AssertContains(headers, ">Transfer-Encoding:chunked")
		AssertNotContains(headers, ">Content-Length:")
		AssertContains(headers, "<Content-Length:"+strconv.Itoa(len(body)))
		AssertNotContains(headers, "<Transfer-Encoding:")
	} else {
		AssertContains(headers, ">Content-Length:"+strconv.Itoa(len(body)))
		AssertNotContains(headers, ">Transfer-Encoding:")
		AssertContains(headers, "<Transfer-Encoding:chunked")
		AssertNotContains(headers, "<Content-Length:")
	}
}

func HttpCliServerChunkedCurlUploadTest(s *Http1Suite) {
	httpCliServerChunkedCurlTest(s, true)
}

func HttpCliServerChunkedCurlDownloadTest(s *Http1Suite) {
	httpCliServerChunkedCurlTest(s, false)
}

func HttpCliServerChunkedLargeFifoTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 2048 uri http://" + address)
	conn, reader := httpCliChunkedConnect(address, "PUT", "/echo", "Transfer-Encoding: chunked\r\n", "")
	defer conn.Close()
	time.Sleep(20 * time.Millisecond)
	body := strings.Repeat("buffered-chunked-body!", 64*1024)
	wire := httpCliChunkedBody(body)
	n, err := io.WriteString(conn, wire)
	AssertNil(err)
	AssertEqual(len(wire), n)
	AssertNil(conn.(*net.TCPConn).CloseWrite())
	httpCliChunkedReply(conn, reader, "PUT", body, http.StatusOK, false)
}

func HttpCliServerChunkedBadFramingTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http cli server fifo-size 4 uri http://" + address)
	tests := []struct {
		name, body string
		fin        bool
	}{
		{"invalid hex", "g\r\n", false},
		{"overflow", "10000000000000000\r\n", false},
		{"size LF", "1\nx\r\n0\r\n\r\n", false},
		{"data CRLF", "1\r\nx!\r\n0\r\n\r\n", false},
		{"invalid extension", "0;x=\"unterminated\r\n\r\n", false},
		{"invalid trailer", "0\r\nNo-Colon\r\n\r\n", false},
		{"oversized extension", "0;x=" + strings.Repeat("a", 8192) + "\r\n\r\n", false},
		{"oversized trailers", "0\r\nX:" + strings.Repeat("a", 65536) + "\r\n\r\n", false},
		{"FIN before size", "", true},
		{"FIN in size", "a", true},
		{"FIN in payload", "4\r\nab", true},
		{"FIN before last chunk", "1\r\nx\r\n", true},
		{"FIN after backpressured payload", fmt.Sprintf("%x\r\n%s\r\n", 128*1024, strings.Repeat("x", 128*1024)), true},
		{"FIN after zero chunk", "0\r\n", true},
		{"FIN in trailer", "0\r\nX: value\r\n\r", true},
	}
	for _, test := range tests {
		Log(test.name)
		conn, reader := httpCliChunkedConnect(address, "POST", "/echo", "Transfer-Encoding: chunked\r\n", test.body)
		defer conn.Close()
		if test.fin {
			AssertNil(conn.(*net.TCPConn).CloseWrite())
		}
		httpCliChunkedReply(conn, reader, "POST", "", http.StatusBadRequest, false)
	}
	conn, reader := httpCliChunkedConnect(address, "POST", "/echo", "Transfer-Encoding: chunked\r\n", httpCliChunkedBody("still alive"))
	defer conn.Close()
	httpCliChunkedReply(conn, reader, "POST", "still alive", http.StatusOK, false)
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(1, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEqual(len(tests)-1, HttpStatTotal(stats, "connections protocol error"), stats)
}

func HttpCliServerChunkedResetBeforeAcceptTest(s *Http1Suite) {
	s.SkipIfMultiWorker()
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	Log(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	AssertNotContains(vpp.Vppctl("show interface"), "loop0")

	// Headers and malformed or truncated framing arrive before acceptance.
	for _, test := range []struct {
		body string
		fin  bool
	}{{"g\r\n", false}, {"g\r\n", true}, {"", true}} {
		conn, reader := httpCliChunkedConnect(address, "GET", "/create/loopback/interface",
			"Transfer-Encoding: chunked\r\n", test.body)
		defer conn.Close()
		if test.fin {
			AssertNil(conn.(*net.TCPConn).CloseWrite())
		}
		httpCliChunkedReply(conn, reader, "GET", "", http.StatusBadRequest, false)
		AssertNotContains(vpp.Vppctl("show interface"), "loop0", "malformed body executed a CLI command")
	}

	// A complete chunked body in the same write must still execute the command.
	conn, reader := httpCliChunkedConnect(address, "GET", "/create/loopback/interface",
		"Transfer-Encoding: chunked\r\n", "0\r\n\r\n")
	defer conn.Close()
	response, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	AssertNil(err)
	defer response.Body.Close()
	AssertHttpStatus(response, http.StatusOK)
	data, err := io.ReadAll(response.Body)
	AssertNil(err)
	AssertContains(string(data), "loop0")
	AssertContains(vpp.Vppctl("show interface"), "loop0")
}

func HttpCliServerChunkedHeadersTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, headers := range []string{
		"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
		"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
		"Transfer-Encoding: chunked\r\ntransfer-encoding: chunked\r\n",
		"Transfer-Encoding: chunked, chunked\r\n",
		"Transfer-Encoding: gzip\r\n",
		"Transfer-Encoding: gzip, chunked\r\n",
		"Transfer-Encoding: chunked, gzip\r\n",
		"Transfer-Encoding: chunked,\r\n",
		"Transfer-Encoding: chunked;foo=bar\r\n",
	} {
		Log(headers)
		conn, reader := httpCliChunkedConnect(address, "POST", "/echo", headers, "0\r\n\r\n")
		defer conn.Close()
		httpCliChunkedReply(conn, reader, "POST", "", http.StatusBadRequest, false)
	}
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.0\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", address)
	AssertNil(err)
	httpCliChunkedReply(conn, bufio.NewReader(conn), "POST", "", http.StatusBadRequest, false)
}

func HttpCliServerChunkedEarlyReplyTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	conn, reader := httpCliChunkedConnect(address, "POST", "/show/version", "Transfer-Encoding: chunked\r\n", "100000\r\npartial")
	defer conn.Close()
	httpCliChunkedReply(conn, reader, "POST", "", http.StatusMethodNotAllowed, false)
}

func HttpCliServerChunkedTlsTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Https)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server http1-only fifo-size 4 uri https://" + address)
	client := NewHttpClient(defaultHttpTimeout, false)
	defer client.CloseIdleConnections()
	for _, method := range []string{"GET", "POST", "PUT"} {
		body := strings.Repeat("tls-chunked-request!", 8192)
		request, err := http.NewRequest(method, "https://"+address+"/echo", io.NopCloser(strings.NewReader(body)))
		AssertNil(err)
		response, err := client.Do(request)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		AssertEqual(int64(len(body)), response.ContentLength)
		AssertEqual(true, response.Close)
		data, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertEqual(body, string(data))
		AssertNil(response.Body.Close())
	}
}

func HttpCliServerChunkedCliTest(s *Http1Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	for _, body := range []string{"", "ignored", strings.Repeat("ignored-body!", 8192)} {
		Log("CLI request body length ", len(body))
		conn, reader := httpCliChunkedConnect(address, "GET", "/show/version",
			"Transfer-Encoding: chunked\r\nAccept: text/plain\r\n", httpCliChunkedBody(body))
		defer conn.Close()
		response, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		AssertEqual(true, response.Close)
		data, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertContains(string(data), "vpp")
		AssertNil(response.Body.Close())
		_, err = reader.ReadByte()
		AssertEqual(io.EOF, err)
		AssertNil(conn.Close())
	}
}

func httpCliMethodsEndToEnd(client *VppInstance, uri, transportOptions string) {
	for _, method := range []string{"head", "options", "delete", "patch"} {
		for _, dataType := range []string{"", "use-ptr"} {
			output := client.Vppctl("http cli client %s method %s %s data method-payload fifo-size 4 uri %s/echo",
				transportOptions, method, dataType, uri)
			if method == "head" || method == "options" {
				AssertEmpty(strings.TrimSpace(output))
			} else {
				AssertEqual("method-payload", strings.TrimSpace(output))
			}
			output = client.Vppctl("http cli client %s method %s %s uri %s/show/version",
				transportOptions, method, dataType, uri)
			if method == "head" || method == "options" {
				AssertEmpty(strings.TrimSpace(output))
			} else {
				AssertContains(output, "405 Method Not Allowed")
			}
		}
	}
	output := client.Vppctl("http cli client %s uri %s/show/version", transportOptions, uri)
	AssertContains(output, "<html>")
}

func HttpCliEchoTest(s *VethsSuite) {
	server := s.Containers.ServerVpp.VppInstance
	client := s.Containers.ClientVpp.VppInstance
	address := net.JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	server.Vppctl("http cli server fifo-size 4 uri http://" + address)
	body := strings.Repeat("0123456789AbCdEf", 8*1024)
	AssertNil(client.Container.CreateFile("/tmp/http-cli-echo.txt", body))
	for _, method := range []string{"get", "post", "put", "delete", "patch"} {
		for _, options := range []string{"", "use-ptr", "stream"} {
			for _, target := range []string{"/echo", "/echo-stream", "/echo-stream-close", "/echo-stream-drain"} {
				output := client.Vppctl("http cli client method %s file /tmp/http-cli-echo.txt fifo-size 4 %s uri http://%s%s",
					method, options, address, target)
				AssertEqual(body, strings.TrimSpace(output))
			}
		}
	}
	httpCliMethodsEndToEnd(client, "http://"+address, "")
}

func HttpClientTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest("GET", "/test"),
			ghttp.VerifyHeader(http.Header{"User-Agent": []string{"http_cli_client"}}),
			ghttp.VerifyHeader(http.Header{"Accept": []string{"text/html"}}),
			ghttp.RespondWith(http.StatusOK, "<html><body><p>Hello</p></body></html>"),
		))
	server.Start()
	defer server.Close()
	uri := "http://" + serverAddress
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl("http cli client uri " + uri + "/test")

	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")
}

func HttpCliSmallRxFifoReplyTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	vpp := s.Containers.Vpp.VppInstance

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(false),
			ghttp.VerifyRequest("GET", "/test"),
			ghttp.RespondWith(http.StatusOK, "ok",
				http.Header{"X-Large-Header": {strings.Repeat("a", 6000)}}),
		))
	server.Start()
	defer server.Close()

	uri := "http://" + serverAddress + "/test"
	o := vpp.Vppctl("http cli client fifo-size 1 uri " + uri)

	Log(o)
	AssertContains(o, "transport closed")
}

func HttpCliFragmentedReplyTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("fragmented-body!", 4096)
	server, address := httpCliTestServer(s)
	server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Connection", "close")
		for offset, part := 0, 0; offset < len(body); part++ {
			size := 1024
			if part%2 != 0 {
				size = 8192
			}
			end := min(offset+size, len(body))
			_, err := io.WriteString(w, body[offset:end])
			AssertNil(err)
			w.(http.Flusher).Flush()
			offset = end
			// Exercise both waiting for another packet and app FIFO backpressure.
			time.Sleep(10 * time.Millisecond)
		}
	})
	server.Start()
	defer server.Close()
	output := vpp.Vppctl("http cli client fifo-size 4 uri http://%s/test", address)
	AssertEqual(body, strings.TrimSpace(output))
}

func HttpClientChunkedDownloadTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	data := make([]byte, 128*1024)
	for i := range data {
		data[i] = byte(i)
	}
	response := string(data)
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest("GET", "/"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.(http.Flusher).Flush()
				_, err := io.WriteString(w, response)
				AssertNil(err)
			}),
		))
	server.Start()
	defer server.Close()
	uri := "http://" + serverAddress
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl("http client save-to response.txt fifo-size 64k max-body-size 64k uri " + uri)

	Log(o)
	file_contents, err := vpp.Container.Exec(false, "cat /tmp/response.txt")
	AssertNil(err)
	AssertContains(file_contents, response)
	AssertEqual(len(file_contents), len(response))
}

func HttpClientChunkedBodyTest(s *Http1Suite) {
	for _, body := range []string{"", "small-body", strings.Repeat("over-limit!", 8192)} {
		for _, limit := range []string{"4k", "256k"} {
			output := httpCliClientRawReply(s, "http client verbose fifo-size 4k max-body-size "+limit, func(conn *net.TCPConn) error {
				_, err := io.WriteString(conn, httpCliChunkedResponseHeaders+httpCliChunkedBody(body))
				return err
			})
			AssertContains(output, "200 OK")
			if len(body) > 4096 && limit == "4k" {
				AssertContains(output, fmt.Sprintf("response body over limit, read total %d bytes", len(body)))
			} else if body != "" {
				AssertContains(output, body)
			} else {
				AssertNotContains(output, "binary file")
			}
		}
	}
}

func HttpClientChunkedRedirectTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	server, address := httpCliTestServer(s)
	var firstPeer string
	server.AppendHandlers(func(w http.ResponseWriter, r *http.Request) {
		firstPeer = r.RemoteAddr
		w.Header().Set("Location", "/destination")
		w.WriteHeader(http.StatusFound)
		w.(http.Flusher).Flush()
		_, err := io.WriteString(w, "redirecting")
		AssertNil(err)
	}, func(w http.ResponseWriter, r *http.Request) {
		AssertEqual("/destination", r.URL.Path)
		AssertEqual(false, firstPeer == r.RemoteAddr, "streamed response requires a fresh connection")
		w.Header().Set("Content-Type", "text/plain")
		w.(http.Flusher).Flush()
		_, err := io.WriteString(w, "redirect-complete")
		AssertNil(err)
	})
	server.Start()
	defer server.Close()
	output := vpp.Vppctl("http client redirect verbose fifo-size 4k uri http://%s/test", address)
	AssertContains(output, "200 OK")
	AssertContains(output, "redirect-complete")
}

func HttpClientPeerCloseRedirectTest(s *Http1Suite) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer listener.Close()
	finished := make(chan error, 1)
	go func() {
		finished <- func() error {
			for _, exchange := range []struct{ path, response string }{
				{"/test", "HTTP/1.1 302 Found\r\nLocation: /destination\r\nConnection: close\r\nContent-Length: 11\r\n\r\nredirecting"},
				{"/destination", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 17\r\n\r\nredirect-complete"},
			} {
				if err := listener.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
					return err
				}
				conn, err := listener.AcceptTCP()
				if err != nil {
					return err
				}
				defer conn.Close()
				if err = conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
					return err
				}
				reader := bufio.NewReader(conn)
				request, err := http.ReadRequest(reader)
				if err != nil {
					return err
				}
				if request.Method != "GET" || request.URL.Path != exchange.path {
					return fmt.Errorf("expected GET %s, got %s %s", exchange.path, request.Method, request.URL.Path)
				}
				if _, err = io.WriteString(conn, exchange.response); err != nil {
					return err
				}
				if b, err := reader.ReadByte(); err != io.EOF {
					return fmt.Errorf("after %s: expected client EOF, got %q, %v", exchange.path, b, err)
				}
			}
			return nil
		}()
	}()
	output := s.Containers.Vpp.VppInstance.Vppctl("http client http1 redirect verbose timeout 5 uri http://%s/test", listener.Addr().String())
	AssertNil(<-finished)
	AssertContains(output, "200 OK")
	AssertContains(output, "redirect-complete")
	AssertNotContains(output, "transport closed")
}

func HttpClientPutStreamingTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	vpp := s.Containers.Vpp.VppInstance
	fileName := "/tmp/test_put_streaming.txt"
	body := strings.Repeat("0123456789abcdef", 8*1024)

	AssertNil(vpp.Container.CreateFile(fileName, body))

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(false),
			ghttp.VerifyRequest("PUT", "/test"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				AssertEqual([]string{"chunked"}, r.TransferEncoding)
				AssertEqual(int64(-1), r.ContentLength)
				data, err := io.ReadAll(r.Body)
				AssertNil(err, fmt.Sprint(err))
				AssertEqual(body, string(data))
				w.WriteHeader(http.StatusCreated)
			}),
		))
	server.Start()
	defer server.Close()

	uri := "http://" + serverAddress + "/test"
	o := vpp.Vppctl("http client put verbose fifo-size 32k uri " + uri + " file " + fileName)

	Log(o)
	AssertContains(o, "201 Created")
}

func HttpClientResponseLengthOverflowTest(s *Http1Suite) {
	for _, length := range []string{
		"18446744073709551558", "18446744073709551559",
		"18446744073709551560", "18446744073709551615",
	} {
		for _, body := range []string{"", "partial"} {
			Log("Content-Length %s, buffered body %q", length, body)
			output := httpCliClientRawReply(s, "http client fifo-size 4k verbose", func(conn *net.TCPConn) error {
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: "+length+"\r\n\r\n"+body); err != nil {
					return err
				}
				return conn.CloseWrite()
			})
			AssertContains(output, "latency:")
			AssertNotContains(output, "timeout")
		}
	}
	AssertContains(s.Containers.Vpp.VppInstance.Vppctl("show version"), "vpp")
}

func HttpClientBodySizeTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest("GET", "/test"),
			ghttp.RespondWith(http.StatusOK, "<html><body><p>Hello</p></body></html>"),
		))
	server.Start()
	defer server.Close()
	uri := "http://" + serverAddress + "/test"
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl("http client max-body-size 5 verbose uri " + uri)

	Log(o)
	AssertContains(o, "* response body over limit", "response body size info not found in result!")
	AssertContains(o, ", read total 38 bytes", "client retrieved invalid amount of bytes!")
}

func HttpClientInvalidHeaderNameTest(s *Http1Suite) {
	serverAddress := s.HostAddr()
	l, err := net.Listen("tcp", serverAddress+":80")
	AssertNil(err, fmt.Sprint(err))
	defer l.Close()
	releasePeer := make(chan struct{})
	defer close(releasePeer)
	go func() {
		b := make([]byte, 512)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
			return
		}
		_, err = conn.Read(b)
		if err != nil {
			return
		}
		_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\n\xE0\x81\x9C\r\n\r\n"))
		if err != nil {
			return
		}
		// Keep the peer open so the VPP client must expire FIN_WAIT_2.
		<-releasePeer
	}()
	uri := "http://" + serverAddress + "/index.html"
	vpp := s.Containers.Vpp.VppInstance
	baseline := vpp.Vppctl("show session")
	o := vpp.Vppctl("http client uri " + uri + " timeout 5")
	Log(o)
	AssertContains(o, "transport closed")

	var sessions string
	for range 60 {
		sessions = vpp.Vppctl("show session")
		if sessions == baseline {
			break
		}
		time.Sleep(1 * time.Second)
	}
	AssertEqual(baseline, sessions, "TCP and HTTP sessions must be freed")
	AssertContains(vpp.Vppctl("show tcp stats"), " 1 timeout fin-wait-2")
	o = vpp.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections protocol error"))
}

func HttpClientErrRespTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest("GET", "/test"),
			ghttp.RespondWith(http.StatusNotFound, "404: Not Found"),
		))
	server.Start()
	defer server.Close()
	uri := "http://" + serverAddress
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl("http cli client uri " + uri + "/test")

	Log(o)
	AssertContains(o, "404: Not Found", "error not found in the result!")
}

func HttpClientEmptyContentLengthResponseTest(s *Http1Suite) {
	output := httpCliClientRawReply(s, "http client verbose timeout 5", func(conn *net.TCPConn) error {
		_, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n")
		return err
	})
	Log(output)
	AssertNotContains(output, "HTTP/1.1 200 OK", "empty Content-Length response must be discarded")
}

func HttpClientContentLengthOverrunTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	const body = "valid response body"
	const extra = "unexpected bytes"
	headers := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body))
	responsesReceived := func(stats string) int {
		return HttpStatTotal(stats, "responses received")
	}

	for i, fragmented := range []bool{false, true} {
		output := httpCliClientRawReply(s, "http cli client wait-for-close", func(conn *net.TCPConn) error {
			data := headers + body
			if fragmented {
				if _, err := io.WriteString(conn, headers+body[:1]); err != nil {
					return err
				}
				awaitHTTP1CLI(vpp, defaultHttpTimeout,
					WithTransform(responsesReceived, Equal(i+1)), "show http stats")
				if err := conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
					return err
				}
				data = body[1:]
			}
			_, err := io.WriteString(conn, data+extra)
			return err
		})
		AssertEqual(body, strings.TrimSpace(output))
		stats := vpp.Vppctl("show http stats")
		AssertEqual(i+1, HttpStatTotal(stats, "connections protocol error"), stats)
		AssertEqual(0, HttpStatTotal(stats, "connections timeout"), stats)
	}
}

func HttpClientDuplicateHeadersTest(s *Http1Suite) {
	for _, name := range []string{"Content-Length", "Host"} {
		value := "0"
		if name == "Host" {
			value = "example.com"
		}
		for _, values := range [][2]string{{value, ""}, {"", value}, {value, value}, {value, "1"}} {
			By(fmt.Sprintf("duplicate response %s: %q", name, values))
			output := httpCliClientRawReply(s, "http client verbose timeout 5", func(conn *net.TCPConn) error {
				_, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\n%s: %s\r\n%s: %s\r\n\r\n", name, values[0], strings.ToLower(name), values[1])
				return err
			})
			AssertNotContains(output, "HTTP/1.1 200 OK", "duplicate response header must be discarded")
		}
	}
}

func httpClientPostFormTest(s *Http1Suite, usePtr bool) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	body := "field1=value1&field2=value2"

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest("POST", "/test"),
			ghttp.VerifyContentType("application/x-www-form-urlencoded"),
			ghttp.VerifyHeaderKV("Hello", "World"),
			ghttp.VerifyBody([]byte(body)),
			ghttp.RespondWith(http.StatusOK, nil),
		))
	server.Start()
	defer server.Close()

	uri := "http://" + serverAddress + "/test"
	vpp := s.Containers.Vpp.VppInstance
	cmd := "http client post verbose header Hello:World uri " + uri + " data " + body
	if usePtr {
		cmd += " use-ptr"
	}
	o := vpp.Vppctl(cmd)

	Log(o)
	AssertContains(o, "200 OK")
}

func HttpClientPostFormTest(s *Http1Suite) {
	httpClientPostFormTest(s, false)
}

func HttpClientHostHeaderTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	for range 2 {
		// A second Host field would make the server reply 400.
		server.AppendHandlers(ghttp.CombineHandlers(ghttp.VerifyRequest("GET", "/test"),
			ghttp.VerifyHost("example.com"), ghttp.RespondWith(http.StatusOK, nil)))
	}
	server.Start()
	defer server.Close()

	for _, ptr := range []string{"", " use-ptr"} {
		o := s.Containers.Vpp.VppInstance.Vppctl("http client verbose authority example.com%s uri http://%s/test",
			ptr, serverAddress)
		Log(o)
		AssertContains(o, "HTTP/1.1 200 OK")
	}
}

func HttpClientPostFormPtrTest(s *Http1Suite) {
	httpClientPostFormTest(s, true)
}

func HttpClientNoPrintTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest("GET", "/"),
			// Bogus header just for testing
			ghttp.RespondWith(http.StatusOK, "<html><body><p>Hello</p></body></html>", http.Header{"Content-Type": {"image/jpeg"}}),
		))
	server.Start()
	defer server.Close()
	uri := "http://" + serverAddress
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl("http client verbose uri " + uri)

	Log(o)
	AssertContains(o, "* binary file, not printing!", "no warning message found!")
	AssertNotContains(o, "</html>", "</html> found in the result!")
}

func HttpClientGetResponseBodyTest(s *Http1Suite) {
	response := "<body>hello world</body>"
	size := len(response)
	httpClientGet(s, s.Containers.Vpp.VppInstance, response, size, "http", s.Ports.Http)
}

func HttpClientGet128kbResponseTest(s *Http1Suite) {
	response := strings.Repeat("a", 128*1024)
	size := len(response)
	httpClientGet(s, s.Containers.Vpp.VppInstance, response, size, "http", s.Ports.Http)
}

func HttpClientGetTlsNoRespBodyTest(s *Http1Suite) {
	response := ""
	httpClientGet(s, s.Containers.Vpp.VppInstance, response, 0, "https", s.Ports.Http)
}

// not using generated ports
func HttpClientGetResponseBody6Test(s *NoTopo6Suite) {
	response := "<body>hello world</body>"
	size := len(response)
	httpClientGet(s, s.Containers.Vpp.VppInstance, response, size, "http", s.Ports.Http)
}

// not using generated ports
func HttpClientGetTlsResponseBody6Test(s *NoTopo6Suite) {
	response := "<body>hello world</body>"
	size := len(response)
	httpClientGet(s, s.Containers.Vpp.VppInstance, response, size, "https", s.Ports.Http)
}

func golangServer(serverAddress string, proto string) *ghttp.Server {
	var l net.Listener
	var err error

	destinationServer := ghttp.NewUnstartedServer()

	if proto == "https" {
		var cer tls.Certificate
		certFile := "resources/cert/localhost.crt"
		keyFile := "resources/cert/localhost.key"
		cer, err = tls.LoadX509KeyPair(certFile, keyFile)
		AssertNil(err)
		tlsConfig := &tls.Config{Certificates: []tls.Certificate{cer}}
		destinationServer.HTTPTestServer.TLS = tlsConfig
		l, err = tls.Listen("tcp", serverAddress, tlsConfig)
	} else {
		l, err = net.Listen("tcp", serverAddress)
	}
	AssertNil(err, fmt.Sprint(err))

	destinationServer.HTTPTestServer.Listener = l

	return destinationServer
}

func httpClientGet(s httpClientGetInterface, vpp *VppInstance, response string, size int, proto string, port string) {
	var err error

	serverAddress := JoinHostPort(s.HostAddr(), port)
	server := golangServer(serverAddress, proto)
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(false),
			ghttp.VerifyRequest("GET", "/"),
			ghttp.VerifyHeaderKV("Hello", "World"),
			ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
			ghttp.RespondWith(http.StatusOK, string(response), http.Header{"Content-Length": {strconv.Itoa(size)}}),
		))
	server.Start()
	defer server.Close()

	uri := proto + "://" + serverAddress + "/"
	cmd := "http client use-ptr verbose header Hello:World header Test-H2:Test-K2 save-to response.txt uri " + uri

	o := vpp.Vppctl(cmd)
	outputLen := len(o)
	if outputLen > 500 {
		Log(o[:500])
		Log("* HST Framework: output limited to 500 chars to avoid flooding the console. Output length: " + fmt.Sprint(outputLen))
	} else {
		Log(o)
	}
	AssertContains(o, "200 OK")
	AssertContains(o, "Content-Length: "+strconv.Itoa(size))

	file_contents, err := vpp.Container.Exec(false, "cat /tmp/response.txt")
	AssertNil(err)
	AssertContains(file_contents, response)
	AssertEqual(len(file_contents), size)
}

func httpClientGetRedirect(s *Http1Suite, requestMethod string, response string, size int, proto string, httpResponseCode int,
	server1Method string, server2Method string, clientUri string) {
	vpp := s.Containers.Vpp.VppInstance
	destinationAddress := s.HostAddr() + ":" + s.Ports.NginxServer
	redirectServerAddress := s.HostAddr() + ":" + s.Ports.Http
	data := "field1=value1&field2=value2"

	redirectServer := golangServer(redirectServerAddress, proto)
	redirectServer.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest(server1Method, "/"),
			ghttp.VerifyHeaderKV("Hello", "World"),
			ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
			ghttp.VerifyBody([]byte(data)),
			ghttp.RespondWith(
				httpResponseCode,
				"",
				http.Header{
					"Location": {"/test123"},
				},
			),
		),
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest(server2Method, "/test123"),
			ghttp.VerifyHeaderKV("Hello", "World"),
			ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
			ghttp.RespondWith(
				httpResponseCode,
				"",
				http.Header{
					"Location": {"/test"},
				},
			),
		),
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest(server2Method, "/test"),
			ghttp.VerifyHeaderKV("Hello", "World"),
			ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
			ghttp.RespondWith(
				httpResponseCode,
				"",
				http.Header{
					"Location": {"http://" + destinationAddress},
				},
			),
		),
	)

	redirectServer.Start()
	defer redirectServer.Close()

	destinationServer := golangServer(destinationAddress, proto)
	destinationServer.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(true),
			ghttp.VerifyRequest(server2Method, "/"),
			ghttp.RespondWith(
				http.StatusOK,
				response,
				http.Header{"Content-Length": {strconv.Itoa(size)}},
			),
		),
	)
	destinationServer.Start()
	defer destinationServer.Close()

	if requestMethod == "post" {
		requestMethod += " data " + data
	}
	cmd := "http client " + requestMethod + " redirect max-redirects 5 verbose use-ptr header Hello:World header Test-H2:Test-K2 save-to response.txt uri " + clientUri

	o := vpp.Vppctl(cmd)
	outputLen := len(o)
	if outputLen > 500 {
		Log(o[:500])
		Log("* HST Framework: output limited to 500 chars to avoid flooding the console. Output length: " + fmt.Sprint(outputLen))
	} else {
		Log(o)
	}

	AssertContains(o, "200 OK")
	AssertContains(o, "Content-Length: "+strconv.Itoa(size))
	file_contents, err := vpp.Container.Exec(false, "cat /tmp/response.txt")
	AssertNil(err)
	AssertContains(file_contents, response)
	AssertEqual(len(file_contents), size)
}

func HttpClientRedirect302Test(s *Http1Suite) {
	response := "<body>hello world</body>"
	size := len(response)
	uri := "http://" + s.HostAddr() + ":" + s.Ports.Http
	httpClientGetRedirect(s, "post", response, size, "http", http.StatusFound, "POST", "GET", uri)
	stats := s.Containers.Vpp.VppInstance.Vppctl("show http stats version 1")
	AssertEqual(4, HttpStatTotal(stats, "responses received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "responses received 2xx"), stats)
	AssertEqual(3, HttpStatTotal(stats, "responses received 3xx"), stats)
}

func HttpClientRedirect308Test(s *Http1Suite) {
	response := "<body>hello world</body>"
	size := len(response)
	uri := "http://" + s.HostAddr() + ":" + s.Ports.Http
	httpClientGetRedirect(s, "post", response, size, "http", http.StatusPermanentRedirect, "POST", "POST", uri)
}

func HttpClientRedirectRegisteredNameTest(s *Http1Suite) {
	server, address := httpCliTestServer(s)
	server.AppendHandlers(ghttp.CombineHandlers(
		ghttp.VerifyRequest("GET", "/test"),
		ghttp.RespondWith(http.StatusFound, "", http.Header{
			"Location": {"http://example_service.test:443/"},
		}),
	))
	server.Start()
	defer server.Close()

	output := s.Containers.Vpp.VppInstance.Vppctl("http client http1 redirect timeout 5 uri http://%s/test", address)
	AssertContains(output, "failed parsing location header")
}

func HttpClientRedirectLimitTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddr := s.HostAddr() + ":" + s.Ports.Http
	server := golangServer(serverAddr, "http")
	handlers := ghttp.CombineHandlers(
		s.LogHttpReq(false),
		ghttp.VerifyRequest("GET", "/"),
		ghttp.VerifyHeaderKV("Hello", "World"),
		ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
		ghttp.RespondWith(
			http.StatusPermanentRedirect,
			"",
			http.Header{
				"Location": {"http://" + serverAddr},
			},
		),
	)
	for range 6 {
		server.AppendHandlers(handlers)
	}
	server.Start()
	defer server.Close()

	uri := "http://" + serverAddr
	cmd := "http client redirect max-redirects 5 verbose header Hello:World header Test-H2:Test-K2 save-to response.txt uri " + uri

	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "redirect limit")
	AssertContains(o, http.StatusPermanentRedirect)
}

func HttpClientGetRepeatMWTest(s *Http1Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	httpClientRepeat(s, "", "sessions 2")
}

func HttpClientPtrGetRepeatMWTest(s *Http1Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	httpClientRepeat(s, "", "use-ptr sessions 2")
}

func HttpClientGetRepeatTest(s *Http1Suite) {
	httpClientRepeat(s, "", "")
}

func HttpClientPostRepeatTest(s *Http1Suite) {
	httpClientRepeat(s, "post", "")
}

func httpClientRepeat(s *Http1Suite, requestMethod string, clientArgs string) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.Interfaces.Tap.Host.Ip4AddressString() + ":" + s.Ports.NginxServer
	replyCountInt := 0
	repeatAmount := 10000
	durationInSec := 10
	var err error

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())
	logPath := s.Containers.NginxServer.GetContainerWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"

	if requestMethod == "post" {
		fileName := "/tmp/test_file.txt"
		Log(vpp.Container.Exec(false, "fallocate -l 64 "+fileName))
		Log(vpp.Container.Exec(false, "ls -la "+fileName))
		requestMethod += " file /tmp/test_file.txt"
	}

	uri := "http://" + serverAddress + "/index"
	cmd := fmt.Sprintf("http client %s %s duration %d header Hello:World uri %s",
		requestMethod, clientArgs, durationInSec, uri)

	Log("Duration %ds", durationInSec)
	o := vpp.Vppctl(cmd)
	Log(o)

	replyCount, err := s.Containers.NginxServer.Exec(false, "awk 'END { print NR }' "+logPath)
	AssertNil(err)
	if replyCount != "" {
		replyCountInt, err = strconv.Atoi(replyCount[:len(replyCount)-1])
		AssertNil(err)
	}
	// empty the log file
	s.Containers.NginxServer.Exec(false, "truncate -s 0 "+logPath)

	Log("Server response count: %d", replyCountInt)
	AssertNotNil(o)
	AssertNotContains(o, "error")
	AssertGreaterEqual(replyCountInt, 10000, "Server reply count below threshold")

	replyCount = ""
	cmd = fmt.Sprintf("http client %s %s repeat %d header Hello:World uri %s",
		requestMethod, clientArgs, repeatAmount, uri)

	AssertNil(err, fmt.Sprint(err))
	Log("Repeat %d", repeatAmount)
	o = vpp.Vppctl(cmd)
	Log(o)

	replyCount, err = s.Containers.NginxServer.Exec(false, "awk 'END { print NR }' "+logPath)
	AssertNil(err)
	if replyCount != "" {
		replyCountInt, err = strconv.Atoi(replyCount[:len(replyCount)-1])
		AssertNil(err)
	}
	Log("Server response count: %d", replyCountInt)
	AssertNotNil(o)
	AssertNotContains(o, "error")
	AssertEqual(repeatAmount, replyCountInt)
}

func HttpClientGetTimeout(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	vpp := s.Containers.Vpp.VppInstance

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(false),
			ghttp.VerifyRequest("GET", "/timeout"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(5 * time.Second)
			}),
			ghttp.RespondWith(http.StatusOK, nil),
		))
	server.Start()
	defer server.Close()
	uri := "http://" + serverAddress + "/timeout"
	cmd := "http client verbose timeout 1 uri " + uri

	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "error: timeout")
}

func httpClientPostFile(s *Http1Suite, usePtr bool, fileSize int) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	vpp := s.Containers.Vpp.VppInstance
	fileName := "/tmp/test_file.txt"
	Log(vpp.Container.Exec(false, "fallocate -l "+strconv.Itoa(fileSize)+" "+fileName))
	Log(vpp.Container.Exec(false, "ls -la "+fileName))

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(false),
			ghttp.VerifyRequest("POST", "/test"),
			ghttp.VerifyHeader(http.Header{"Content-Length": []string{strconv.Itoa(fileSize)}}),
			ghttp.VerifyContentType("application/octet-stream"),
			ghttp.RespondWith(http.StatusOK, nil),
		))
	server.Start()
	defer server.Close()

	uri := "http://" + serverAddress + "/test"
	cmd := "http client post verbose uri " + uri + " file " + fileName
	if usePtr {
		cmd += " use-ptr"
	}
	o := vpp.Vppctl(cmd)

	Log(o)
	AssertContains(o, "200 OK")
}

func HttpClientPostFileTest(s *Http1Suite) {
	httpClientPostFile(s, false, 32768)
}

func HttpClientPostFilePtrTest(s *Http1Suite) {
	httpClientPostFile(s, true, 131072)
}

func HttpClientPostRejectedTest(s *Http1Suite) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	vpp := s.Containers.Vpp.VppInstance
	fileName := "/tmp/test_file.txt"
	// send something big so we are sure that server respond when we are still sending body
	Log(vpp.Container.Exec(false, "fallocate -l "+strconv.Itoa(10<<20)+" "+fileName))
	Log(vpp.Container.Exec(false, "ls -la "+fileName))

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			s.LogHttpReq(false),
			ghttp.VerifyRequest("POST", "/test"),
			ghttp.RespondWith(http.StatusForbidden, nil),
		))
	server.Start()
	defer server.Close()

	uri := "http://" + serverAddress + "/test"
	cmd := "http client post verbose uri " + uri + " file " + fileName
	o := vpp.Vppctl(cmd)

	Log(o)
	AssertContains(o, "403")
	Log(vpp.Vppctl("show session verbose 2"))
}

func HttpClientGetMemLeakTest(s *VethsSuite) {
	s.SkipUnlessLeakCheck()

	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance

	/* no goVPP less noise */
	clientVpp.Disconnect()

	uri := "http://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1

	serverVpp.Vppctl("http cli server uri " + uri)

	/* warmup request (FIB) */
	clientVpp.Vppctl("http cli client uri " + uri + "/show/version")

	/* let's give it some time to clean up sessions, so local port can be reused and we have less noise */
	time.Sleep(time.Second * 12)

	clientVpp.EnableMemoryTrace()
	traces1, err := clientVpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	clientVpp.Vppctl("http cli client uri " + uri + "/show/vlib/graph")

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 12)

	traces2, err := clientVpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	clientVpp.MemLeakCheck(traces1, traces2)
}

func httpClientRedirectMemLeakFunc(s *Http1Suite, clientMethod string, server1Method string, server2Method string) {
	s.SkipUnlessLeakCheck()

	args := "http://" + s.HostAddr() + ":" + s.Ports.Http + "/"
	if clientMethod == "post" {
		args += " post data field1=value1&field2=value2"
	}
	response := "Hello"
	vpp := s.Containers.Vpp.VppInstance

	/* no goVPP less noise */
	vpp.Disconnect()

	destinationAddress := s.HostAddr() + ":" + s.Ports.NginxServer
	redirectServerAddress := s.HostAddr() + ":" + s.Ports.Http

	redirectServer := golangServer(redirectServerAddress, "http")
	for range 2 {
		redirectServer.AppendHandlers(
			ghttp.CombineHandlers(
				s.LogHttpReq(true),
				ghttp.VerifyRequest(server1Method, "/"),
				ghttp.VerifyHeaderKV("Hello", "World"),
				ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
				ghttp.RespondWith(
					http.StatusFound,
					"",
					http.Header{
						"Location": {"/test123"},
					},
				),
			),
			ghttp.CombineHandlers(
				s.LogHttpReq(true),
				ghttp.VerifyRequest(server2Method, "/test123"),
				ghttp.VerifyHeaderKV("Hello", "World"),
				ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
				ghttp.RespondWith(
					http.StatusFound,
					"",
					http.Header{
						"Location": {"/test"},
					},
				),
			),
			ghttp.CombineHandlers(
				s.LogHttpReq(true),
				ghttp.VerifyRequest(server2Method, "/test"),
				ghttp.VerifyHeaderKV("Hello", "World"),
				ghttp.VerifyHeaderKV("Test-H2", "Test-K2"),
				ghttp.RespondWith(
					http.StatusFound,
					"",
					http.Header{
						"Location": {"http://" + destinationAddress},
					},
				),
			),
		)
	}

	redirectServer.Start()
	defer redirectServer.Close()

	destinationServer := golangServer(destinationAddress, "http")
	for range 2 {
		destinationServer.AppendHandlers(
			ghttp.CombineHandlers(
				s.LogHttpReq(true),
				ghttp.VerifyRequest(server2Method, "/"),
				ghttp.RespondWith(
					http.StatusOK,
					response,
					http.Header{"Content-Length": {strconv.Itoa(len(response))}},
				),
			),
		)
	}
	destinationServer.Start()
	defer destinationServer.Close()

	vpp.Vppctl("http client redirect timeout 5 verbose header Hello:World header Test-H2:Test-K2 save-to response.txt uri " + args)
	// 10s is not enough sometimes
	Log("Sleeping for 12s")
	time.Sleep(time.Second * 12)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	Log(vpp.Vppctl("http client redirect timeout 5 verbose header Hello:World header Test-H2:Test-K2 save-to response.txt uri " + args))
	Log("Sleeping for 12s")
	time.Sleep(time.Second * 12)

	traces2, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)
}

func HttpClientRedirectGetMemLeakTest(s *Http1Suite) {
	httpClientRedirectMemLeakFunc(s, "", "GET", "GET")
}

func HttpClientRedirectPostMemLeakTest(s *Http1Suite) {
	httpClientRedirectMemLeakFunc(s, "post", "POST", "GET")
}

func HttpClientPostMemLeakTest(s *Http1Suite) {
	s.SkipUnlessLeakCheck()

	serverAddress := s.HostAddr() + ":" + s.Ports.Http
	body := "field1=value1&field2=value2"

	uri := "http://" + serverAddress
	vpp := s.Containers.Vpp.VppInstance

	/* no goVPP less noise */
	vpp.Disconnect()

	server := ghttp.NewUnstartedServer()
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	server.HTTPTestServer.Listener = l
	server.AppendHandlers(
		ghttp.CombineHandlers(
			ghttp.VerifyRequest("POST", "/test"),
			ghttp.RespondWith(http.StatusOK, nil),
		),
		ghttp.CombineHandlers(
			ghttp.VerifyRequest("POST", "/test"),
			ghttp.RespondWith(http.StatusOK, nil),
		),
	)
	server.Start()
	defer server.Close()

	/* warmup request (FIB) */
	vpp.Vppctl("http post uri " + uri + " target /test data " + body)

	/* let's give it some time to clean up sessions, so local port can be reused and we have less noise */
	time.Sleep(time.Second * 12)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	vpp.Vppctl("http post uri " + uri + " target /test data " + body)

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 12)

	traces2, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)
}

func HttpInvalidClientRequestMemLeakTest(s *Http1Suite) {
	s.SkipUnlessLeakCheck()

	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http

	/* no goVPP less noise */
	vpp.Disconnect()

	vpp.Vppctl("http cli server uri http://" + serverAddress)

	/* warmup request (FIB) */
	_, err := TcpSendReceive(serverAddress, "\rGET / HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))

	/* let's give it some time to clean up sessions, so local port can be reused and we have less noise */
	time.Sleep(time.Second * 12)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	_, err = TcpSendReceive(serverAddress, "\rGET / HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 12)

	traces2, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)

}

func HttpCliMethodNotAllowedTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	client := NewHttpClient(defaultHttpTimeout, false)
	req, err := http.NewRequest("POST", "http://"+serverAddress+"/test", nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 405)
	AssertHttpHeaderWithValue(resp, "Allow", "GET, HEAD, OPTIONS", "server MUST generate an Allow header")
	AssertHttpHeaderNotPresent(resp, "Content-Type")
	AssertHttpContentLength(resp, int64(0))
}

func HttpCliBadRequestTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	client := NewHttpClient(defaultHttpTimeout, false)
	req, err := http.NewRequest("GET", "http://"+serverAddress, nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 400)
	AssertHttpHeaderNotPresent(resp, "Content-Type")
	AssertHttpContentLength(resp, int64(0))
}

func validatePostInterfaceStats(s *Http1Suite, data string) {
	AssertContains(data, "interface_stats")
	AssertContains(data, s.VppIfName())
	AssertNotContains(data, "error")
	AssertNotContains(data, "local0")
}

func HttpInvalidRequestLineTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	resp, err := TcpSendReceive(serverAddress, " GET / HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "invalid request line start not allowed")

	resp, err = TcpSendReceive(serverAddress, "\rGET / HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "invalid request line start not allowed")

	resp, err = TcpSendReceive(serverAddress, "\nGET / HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "invalid request line start not allowed")

	resp, err = TcpSendReceive(serverAddress, "GET /\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "HTTP-version must be present")

	resp, err = TcpSendReceive(serverAddress, "GET HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "request-target must be present")

	resp, err = TcpSendReceive(serverAddress, "GET  HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "request-target must be present")

	resp, err = TcpSendReceive(serverAddress, "GET / HTTP/x\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "'HTTP/x' invalid http version not allowed")

	resp, err = TcpSendReceive(serverAddress, "get / HTTP/1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "method must be uppercase")

	resp, err = TcpSendReceive(serverAddress, "GET / HTTP1.1\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "'HTTP1.1' invalid http version not allowed")

	resp, err = TcpSendReceive(serverAddress, "/\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")
}

// HttpIncrementalRequestLineTest requires errors to be detected without waiting
// for a request-line terminator, with enough FIFO space to expose the URI limit.
func HttpIncrementalRequestLineTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers fifo-size 128k", address)
	for _, test := range []struct {
		fragments []string
		status    int
	}{
		{[]string{"g"}, http.StatusBadRequest},
		{[]string{"Z"}, http.StatusNotImplemented},
		{[]string{"G", "ETX"}, http.StatusNotImplemented},
		{[]string{"P", "X"}, http.StatusNotImplemented},
		{[]string{"CONNECT", "-"}, http.StatusNotImplemented},
		{[]string{"GET ", " "}, http.StatusBadRequest},
		{[]string{"GET /version.json ", "HTX"}, http.StatusBadRequest},
		{[]string{"GET /version.json HTTP/", "2"}, http.StatusHTTPVersionNotSupported},
		{[]string{"GET /version.json HTTP/1.1", "x"}, http.StatusBadRequest},
		{[]string{"GET /version.json HTTP/1.1\r", "X"}, http.StatusBadRequest},
		{[]string{"GET /", strings.Repeat("x", 65535)}, http.StatusBadRequest},
	} {
		Log("Early request-line rejection: prefix %q, status %d", test.fragments[0], test.status)
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			for i, fragment := range test.fragments {
				AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
				_, err = io.WriteString(conn, fragment)
				AssertNil(err)
				if i < len(test.fragments)-1 {
					AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
					var b [1]byte
					n, readErr := conn.Read(b[:])
					AssertEqual(0, n)
					timeout, ok := readErr.(net.Error)
					AssertEqual(true, ok && timeout.Timeout(), fmt.Sprint(readErr))
				}
			}
			AssertNil(conn.SetReadDeadline(time.Now().Add(2 * time.Second)))
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			AssertNil(err)
			AssertHttpStatus(response, test.status)
			AssertNil(response.Body.Close())
		}()
	}
	readBody := func(conn net.Conn, reader *bufio.Reader, parts []string) (string, error) {
		for i, part := range parts {
			if err := conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
				return "", err
			}
			if _, err := io.WriteString(conn, part); err != nil {
				return "", fmt.Errorf("write fragment %d: %w", i+1, err)
			}
			if i < len(parts)-1 {
				if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
					return "", err
				}
				var b [1]byte
				n, readErr := reader.Read(b[:])
				if n != 0 {
					return "", fmt.Errorf("fragment %d: received a premature response during the quiet period", i+1)
				}
				timeout, ok := readErr.(net.Error)
				if !ok || !timeout.Timeout() {
					return "", fmt.Errorf("fragment %d: expected a quiet-period read timeout, got %v", i+1, readErr)
				}
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
			return "", err
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			return "", fmt.Errorf("read response: %w", err)
		}
		if response.StatusCode != http.StatusOK {
			return "", fmt.Errorf("expected HTTP %d, got %s", http.StatusOK, response.Status)
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return "", fmt.Errorf("read response body: %w", err)
		}
		return string(body), response.Body.Close()
	}
	headers := "Host: example.com\r\n\r\n"
	absoluteLine := "GET http://example.com/version.json?x=a?b HTTP/1.1\r\n"
	lines := []string{
		"GET /version.json?x=a?b HTTP/1.1\r\n",
		"\r\nGET /version.json?x=a?b HTTP/1.1\r\n",
		absoluteLine,
		"GET /version.json HTTP/1.1\r\n",
	}
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	expectedBody, err := readBody(conn, reader, []string{lines[0] + headers})
	AssertNil(err)
	AssertContains(expectedBody, "build_date")
	check := func(conn net.Conn, reader *bufio.Reader, parts []string, description string) error {
		body, err := readBody(conn, reader, parts)
		if err != nil {
			return fmt.Errorf("%s: %w", description, err)
		}
		if body != expectedBody {
			return fmt.Errorf("%s: response body %q, want %q", description, body, expectedBody)
		}
		return nil
	}
	// Each HTTP/1.0 exchange closes the connection after its response.
	const legacyPrefix = "GET /version.json HTTP/1."
	legacyEnd := "0\r\n" + headers
	for _, parts := range [][]string{{legacyPrefix + legacyEnd}, {legacyPrefix, legacyEnd}} {
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			description := fmt.Sprintf("HTTP/1.0 request in %d part(s)", len(parts))
			reader := bufio.NewReader(conn)
			AssertNil(check(conn, reader, parts, description))
			_, err = reader.ReadByte()
			AssertEqual(io.EOF, err, description)
		}()
	}
	// Exercise the sequence of request-line forms on one connection.
	for _, line := range lines[1:] {
		AssertNil(check(conn, reader, []string{line + headers}, fmt.Sprintf("request line %q", line)))
	}
	checkSplits := func(conn net.Conn, reader *bufio.Reader, line string) error {
		Log("Request-line fragmentation invariance: %q", line)
		for split := 1; split < len(line); split++ {
			description := fmt.Sprintf("request line %q, split at byte %d", line, split)
			if err := check(conn, reader, []string{line[:split], line[split:] + headers}, description); err != nil {
				return err
			}
		}
		parts := make([]string, 0, len(line)+1)
		for _, c := range line {
			parts = append(parts, string(c))
		}
		return check(conn, reader, append(parts, headers), fmt.Sprintf("request line %q, bytewise", line))
	}
	// Reuse one connection for every split of each line. Separate connections
	// let the quiet periods overlap. Close the connections on cancellation
	// so a failing check also unblocks the other checks' pending I/O.
	splitChecks, splitCtx := errgroup.WithContext(context.Background())
	stopClosing := context.AfterFunc(splitCtx, func() { conn.Close() })
	defer stopClosing()
	dialer := net.Dialer{Timeout: defaultHttpTimeout}
	for i, line := range lines[:len(lines)-1] {
		splitChecks.Go(func() error {
			conn, err := dialer.DialContext(splitCtx, "tcp", address)
			if err != nil {
				return fmt.Errorf("request line %q: dial: %w", line, err)
			}
			defer conn.Close()
			stopClosing := context.AfterFunc(splitCtx, func() { conn.Close() })
			defer stopClosing()
			reader := bufio.NewReader(conn)
			description := fmt.Sprintf("request line %q", line)
			if line == absoluteLine {
				// Follow a request with a leading CRLF by one whose Host
				// field straddles the first 4 KiB receive FIFO chunk.
				const fifoChunkSize = 4 * 1024
				prefix := "\r\nGET /version.json?pad="
				suffix := " HTTP/1.1\r\n" + headers
				padding := fifoChunkSize - len(prefix) - len(suffix) - len(line) - len(headers)/2
				warmup := prefix + strings.Repeat("x", padding) + suffix
				if err := check(conn, reader, []string{warmup}, "FIFO boundary warm-up"); err != nil {
					return err
				}
				description += " with headers across the FIFO chunk boundary"
			}
			if err := check(conn, reader, []string{line + headers}, description); err != nil {
				return err
			}
			if err := checkSplits(conn, reader, line); err != nil {
				return err
			}
			// Check the next form complete, then fragmented on the same connection.
			next := lines[i+1]
			transition := fmt.Sprintf("request line transition from %q to %q", line, next)
			if err := check(conn, reader, []string{next + headers}, transition); err != nil {
				return err
			}
			split := len(next) / 2
			if strings.HasPrefix(next, "\r\n") {
				// Check that the parser waits for LF after CR on this connection.
				split = 1
			}
			parts := []string{next[:split], next[split:] + headers}
			return check(conn, reader, parts, fmt.Sprintf("%s, split at byte %d", transition, split))
		})
	}
	splitChecks.Go(func() error {
		if err := checkSplits(conn, reader, lines[len(lines)-1]); err != nil {
			return err
		}
		// The total target length includes path, '?' and query. Cross both the
		// u16 limit and a FIFO chunk boundary while keeping headers within limits.
		for _, length := range []int{65534, 65535} {
			target := "/version.json?x=" + strings.Repeat("x", length-len("/version.json?x="))
			if err := check(conn, reader, []string{"GET " + target + " HTTP/1.1\r\n" + headers}, fmt.Sprintf("target length %d", length)); err != nil {
				return err
			}
			parts := []string{"GET " + target[:len(target)-1], target[len(target)-1:] + " HTTP/1.1\r\n" + headers}
			description := fmt.Sprintf("origin-form HTTP/1.1 target length %d, split at byte %d", length, len(parts[0]))
			if err := check(conn, reader, parts, description); err != nil {
				return err
			}
		}

		// Put both field-line and final CRLF at bounded header-scan edges.
		for _, boundary := range []int{253, 254, 255, 256, 257} {
			fields := "Host: example.com\r\nX-Pad: "
			fields += strings.Repeat("x", boundary-len(fields))
			if err := check(conn, reader, []string{"GET /version.json HTTP/1.1\r\n" + fields + "\r\n\r\n"}, fmt.Sprintf("header boundary %d", boundary)); err != nil {
				return err
			}
		}
		return nil
	})
	AssertNil(splitChecks.Wait())

	// Exercise ambiguous P prefixes and retain a coalesced body after CRLF.
	echoAddress := net.JoinHostPort(s.VppAddr(), s.Ports.Https)
	vpp.Vppctl("http cli server uri http://%s", echoAddress)
	echo, err := net.DialTimeout("tcp", echoAddress, defaultHttpTimeout)
	AssertNil(err)
	defer echo.Close()
	echoReader := bufio.NewReader(echo)
	for _, method := range []string{"GET", "POST", "PUT"} {
		request := method + " /echo?x=a?b HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody"
		for split := 1; split <= len(method)+1; split++ {
			description := fmt.Sprintf("%s echo request line, split at byte %d", method, split)
			body, err := readBody(echo, echoReader, []string{request[:split], request[split:]})
			AssertNil(err, description)
			AssertEqual("body", body, description)
		}
	}
}

// HttpFragmentedH2PrefaceTest keeps an undecided method prefix intact when
// handing a cleartext HTTP/2 prior-knowledge connection to the HTTP/2 parser.
func HttpFragmentedH2PrefaceTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers", address)
	check := func(parts []string) {
		conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
		AssertNil(err)
		defer conn.Close()
		AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
		for i, fragment := range parts {
			_, err = io.WriteString(conn, fragment)
			AssertNil(err)
			if i < len(parts)-1 {
				AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
				var b [1]byte
				n, readErr := conn.Read(b[:])
				AssertEqual(0, n)
				timeout, ok := readErr.(net.Error)
				AssertEqual(true, ok && timeout.Timeout(), fmt.Sprint(readErr))
			}
		}
		AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
		framer := http2.NewFramer(conn, conn)
		AssertNil(framer.WriteSettings(http2.Setting{ID: http2.SettingEnablePush, Val: 0}))
		for range 4 {
			frame, err := framer.ReadFrame()
			AssertNil(err)
			if settings, ok := frame.(*http2.SettingsFrame); ok {
				if settings.IsAck() {
					return
				}
				AssertNil(framer.WriteSettingsAck())
			}
		}
		Fail("HTTP/2 did not acknowledge SETTINGS after the fragmented preface")
	}
	check([]string{http2.ClientPreface})
	for split := 1; split < len(http2.ClientPreface); split++ {
		Log("HTTP/2 preface split at %d", split)
		check([]string{http2.ClientPreface[:split], http2.ClientPreface[split:]})
	}
	parts := make([]string, 0, len(http2.ClientPreface))
	for _, c := range http2.ClientPreface {
		parts = append(parts, string(c))
	}
	check(parts)
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats"), "connections protocol error"))
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(len(http2.ClientPreface)+1, HttpStatTotal(stats, "connections accepted"), stats)
	stats = vpp.Vppctl("show http stats version 1")
	AssertEqual(0, HttpStatTotal(stats, "connections accepted"), stats)
}

func tcpStatTotal(stats, name string) int {
	total := 0
	for line := range strings.SplitSeq(stats, "\n") {
		if count, found := strings.CutSuffix(strings.TrimSpace(line), " "+name); found {
			value, err := strconv.Atoi(count)
			AssertNil(err, stats)
			total += value
		}
	}
	return total
}

func HttpTimerSessionDisable(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	// Make both accepts use the same timer wheel so the new connection
	// exercises any timers left on the original wheel after re-enable.
	for queue := range vpp.CpuConfig.NumWorkers {
		AssertEmpty(vpp.Vppctl("set interface rx-placement %s queue %d worker 0", s.VppIfName(), queue))
	}

	openIdleConn := func(address string) *bufio.Reader {
		conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
		AssertNil(err)
		DeferCleanup(conn.Close)
		AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		_, err = fmt.Fprintf(conn, "GET /version.json HTTP/1.1\r\nHost: %s\r\n\r\n", address)
		AssertNil(err)
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, nil)
		AssertNil(err)
		AssertEqual(http.StatusOK, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		AssertNil(err)
		AssertNil(resp.Body.Close())
		AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
		return reader
	}

	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	Log(vpp.Vppctl("http static server uri tcp://%s url-handlers keepalive-timeout 5", address))
	openIdleConn(address)
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats"), "connections timeout"))

	Log(vpp.Vppctl("session disable"))
	Log(vpp.Vppctl("session enable"))

	// Keep the original connection idle while testing a new listener. Its
	// earlier timeout would have been counted by the time the new one expires.
	address = net.JoinHostPort(s.VppAddr(), s.Ports.Https)
	Log(vpp.Vppctl("http static listener add uri tcp://%s url-handlers keepalive-timeout 6", address))
	reader := openIdleConn(address)
	_, err := reader.ReadByte()
	AssertMatchError(err, io.EOF, "new connection did not time out after re-enable")
	AssertEqual(1, HttpStatTotal(vpp.Vppctl("show http stats"), "connections timeout"))
}

func HttpRequestLineTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	resp, err := TcpSendReceive(serverAddress, "\r\nGET /show/version HTTP/1.1\r\nHost:"+serverAddress+"\r\nUser-Agent:test\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 200 OK")
	AssertContains(resp, "<html>", "html content not found")
}

func HttpInvalidTargetSyntaxTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers debug"))

	resp, err := TcpSendReceive(serverAddress, "GET /interface|stats.json HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "'|' not allowed in target path")

	resp, err = TcpSendReceive(serverAddress, "GET /interface#stats.json HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "'#' not allowed in target path")

	resp, err = TcpSendReceive(serverAddress, "GET /interface%stats.json HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request",
		"after '%' there must be two hex-digit characters in target path")

	resp, err = TcpSendReceive(serverAddress, "GET /interface%1stats.json HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request",
		"after '%' there must be two hex-digit characters in target path")

	resp, err = TcpSendReceive(serverAddress, "GET /interface%Bstats.json HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request",
		"after '%' there must be two hex-digit characters in target path")

	resp, err = TcpSendReceive(serverAddress, "GET /interface%stats.json%B HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request",
		"after '%' there must be two hex-digit characters in target path")

	resp, err = TcpSendReceive(serverAddress, "GET /version.json?verbose?>true HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "'>' not allowed in target query")

	resp, err = TcpSendReceive(serverAddress, "GET /version.json?verbose%true HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request",
		"after '%' there must be two hex-digit characters in target query")

	resp, err = TcpSendReceive(serverAddress, "GET /version.json?verbose=%1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request",
		"after '%' there must be two hex-digit characters in target query")

	resp, err = TcpSendReceive(serverAddress, "GET * HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "asterisk-form is only used for a server-wide OPTIONS request")

	resp, err = TcpSendReceive(serverAddress, "GET www.example.com:80 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "authority-form is only used for CONNECT requests")

	resp, err = TcpSendReceive(serverAddress, "CONNECT https://www.example.com/tunnel HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "CONNECT requests must use authority-form only")

	resp, err = TcpSendReceive(serverAddress, "GET index HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")
}

// Require the same rejection and connection close with the last field name
// split before its colon, so duplicate detection also spans separate RX events.
func http1RejectHeaderRequest(address, headers string) {
	request := "GET /show/version HTTP/1.1\r\n" + headers + "\r\n"
	lastFieldStart := strings.LastIndex(request[:len(request)-4], "\r\n") + 2
	colon := lastFieldStart + strings.Index(request[lastFieldStart:], ":")
	for _, split := range []int{len(request), colon} {
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
			_, err = io.WriteString(conn, request[:split])
			AssertNil(err)
			if split != len(request) {
				AssertNil(conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)))
				var b [1]byte
				_, err = conn.Read(b[:])
				timeout, ok := err.(net.Error)
				AssertEqual(true, ok && timeout.Timeout(), "incomplete header name must wait for more data")
				AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
				_, err = io.WriteString(conn, request[split:])
				AssertNil(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, nil)
			AssertNil(err)
			defer response.Body.Close()
			AssertHttpStatus(response, http.StatusBadRequest)
			_, err = io.Copy(io.Discard, response.Body)
			AssertNil(err)
			_, err = reader.ReadByte()
			AssertEqual(io.EOF, err, "invalid header must close the connection")
		}()
	}
}

func HttpInvalidContentLengthTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	for _, value := range []string{"", " \t ", "a", "111111111111111111111111111111111111111111111111"} {
		By(fmt.Sprintf("invalid Content-Length %q", value))
		http1RejectHeaderRequest(serverAddress, "Host: example.com\r\nContent-Length: "+value+"\r\n")
	}
	for _, values := range [][2]string{{"0", ""}, {"", "0"}, {"0", "0"}, {"0", "1"}, {"", ""}} {
		By(fmt.Sprintf("duplicate Content-Length %q", values))
		http1RejectHeaderRequest(serverAddress, "Host: example.com\r\nContent-Length: "+values[0]+"\r\ncOnTeNt-LeNgTh: "+values[1]+"\r\n")
	}
}

func HttpContentLengthTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers debug max-body-size 12"))
	ifName := s.VppIfName()

	resp, err := TcpSendReceive(serverAddress,
		"POST /interface_stats.json HTTP/1.1\r\nHost: example.com\r\nContent-Length:4\r\n\r\n"+ifName)
	AssertNil(err, fmt.Sprint(err))
	validatePostInterfaceStats(s, resp)

	resp, err = TcpSendReceive(serverAddress,
		"POST /interface_stats.json HTTP/1.1\r\nHost: example.com\r\nContent-Length:  4 \r\n\r\n"+ifName)
	AssertNil(err, fmt.Sprint(err))
	validatePostInterfaceStats(s, resp)

	resp, err = TcpSendReceive(serverAddress,
		"POST /interface_stats.json HTTP/1.1\r\nHost: example.com\r\nContent-Length:\t\t4\r\n\r\n"+ifName)
	AssertNil(err, fmt.Sprint(err))
	validatePostInterfaceStats(s, resp)
}

func HttpContentLengthLongerBodyTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http cli server uri http://%s", address))

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))

	const payload = "ping"
	_, err = fmt.Fprintf(conn, "POST /echo HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", address, len(payload))
	AssertNil(err)
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(func(stats string) int {
		return HttpStatTotal(stats, "requests received")
	}, Equal(1)), "show http stats")

	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "%sGET /echo HTTP/1.1\r\nHost: %s\r\n\r\n", payload, address)
	AssertNil(err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	AssertEqual(int64(len(payload)), resp.ContentLength)
	AssertEqual(true, resp.Close)
	AssertHttpBody(resp, payload)
	AssertNil(resp.Body.Close())
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err, "the completed response must be followed by EOF")
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(len(payload), HttpStatTotal(stats, "request body bytes received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "completed request bodies received"), stats)
	AssertEqual(0, HttpStatTotal(stats, "aborted request bodies received"), stats)
	AssertEqual(len(payload), HttpStatTotal(stats, "response body bytes sent"), stats)
	AssertEqual(1, HttpStatTotal(stats, "completed response bodies sent"), stats)
}

func HttpHeaderErrorConnectionDropTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers debug max-body-size 12"))
	request := "POST /interface_stats.json HTTP/1.1\r\nHost: example.com\r\nContent-Length: 18234234\r\n\r\n" + s.VppIfName()
	conn, err := net.DialTimeout("tcp", serverAddress, time.Second*30)
	AssertNil(err, fmt.Sprint(err))
	err = conn.SetDeadline(time.Now().Add(time.Second * 10))
	AssertNil(err, fmt.Sprint(err))
	_, err = conn.Write([]byte(request))
	AssertNil(err, fmt.Sprint(err))
	reply := make([]byte, 1024)
	_, err = conn.Read(reply)
	AssertNil(err, fmt.Sprint(err))
	AssertContains(string(reply), "HTTP/1.1 413 Content Too Large")
	check := make([]byte, 1)
	_, err = conn.Read(check)
	AssertEqual(err, io.EOF)
}
func HttpMethodNotImplementedTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	client := NewHttpClient(defaultHttpTimeout, false)
	req, err := http.NewRequest("X-EXTENSION", "http://"+serverAddress+"/show/version", nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 501)
	AssertHttpHeaderNotPresent(resp, "Content-Type")
	AssertHttpContentLength(resp, int64(0))
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats version 1"), "connections protocol error"))
}

func HttpVersionNotSupportedTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	resp, err := TcpSendReceive(serverAddress, "GET / HTTP/2\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 505 HTTP Version Not Supported")
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats version 1"), "connections protocol error"))
}

func HttpUriDecodeTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	client := NewHttpClient(defaultHttpTimeout, false)
	for _, tc := range []struct {
		path, want string
	}{
		{"/show/version/verbose", "Compiler"},
		{"/sh%6fw%20versio%6E%20verbose", "Compiler"},
		{"/sh%6fw//versio%6E/verbose/", "Compiler"},
		{"/show%2Fversion/verbose", "unknown input"},
		{"/echo/left%2fright/next", "left/right next"},
		{"/echo/left%252Fright/next", "left%2Fright next"},
	} {
		resp, err := client.Get("http://" + serverAddress + tc.path)
		AssertNil(err, tc.path)
		AssertHttpStatus(resp, http.StatusOK, tc.path)
		AssertHttpHeaderWithValue(resp, "Content-Type", "text/html", tc.path)
		data, err := io.ReadAll(resp.Body)
		AssertNil(resp.Body.Close(), tc.path)
		AssertNil(err, tc.path)
		AssertContains(string(data), tc.want, tc.path)
	}
}

func http1ReadTargetHeaders(address, method, target string) *http.Response {
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err, target)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\n\r\n", method, target, address)
	AssertNil(err, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	AssertNil(err, target)
	return resp
}

func HttpAbsoluteFormUriTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	for _, requestLine := range []string{
		"GET http://" + serverAddress + "/show/version",
		"GET http://" + serverAddress + "/show%20version?q=a%2Fb/?",
		"GET hTtPs://[::1]:443/show/version",
		"OPTIONS http://a",
		"OPTIONS http://a/",
		"OPTIONS http://a/?",
		"OPTIONS http://a?q=a/b",
		"OPTIONS HTTP://%65xample.com",
		"OPTIONS https://[::1]:443",
	} {
		method, target, _ := strings.Cut(requestLine, " ")
		resp := http1ReadTargetHeaders(serverAddress, method, target)
		AssertHttpStatus(resp, http.StatusOK, requestLine)
	}
	// The CLI server ignores the authority and query, so the transport must reject these.
	for _, target := range []string{
		"/show/version?q=%", "http://a/show/version?q=%", "http://a?q=%",
		"http://example%", "http://example%/", "http://example:bad", "http://[::1",
	} {
		resp := http1ReadTargetHeaders(serverAddress, "OPTIONS", target)
		AssertHttpStatus(resp, http.StatusBadRequest, target)
		AssertEqual(true, resp.Close, target)
	}

	for _, target := range []string{"http:443", "https:80", "[::1]:443"} {
		resp := http1ReadTargetHeaders(serverAddress, "CONNECT", target)
		// The CLI's Allow header confirms the request reached the application.
		AssertHttpStatus(resp, http.StatusMethodNotAllowed, target)
		AssertHttpHeaderWithValue(resp, "Allow", "GET, HEAD, OPTIONS", target)
	}

	for _, target := range []string{"http:443x", "https:", "example.com:65536", "[::1]:443?x=1"} {
		resp := http1ReadTargetHeaders(serverAddress, "CONNECT", target)
		AssertHttpStatus(resp, http.StatusBadRequest, target)
		AssertEqual(true, resp.Close, target)
	}
}

func HttpInvalidAuthorityFormUriTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("test proxy server fifo-size 512k server-uri http://%s", serverAddress)

	for _, target := range []string{"1.2.3.4", "1.2.3.4:", "[dead:beef::1234]", "[dead:beef::1234]:"} {
		resp, err := TcpSendReceive(serverAddress, "CONNECT "+target+" HTTP/1.1\r\nHost: example.com\r\n\r\n")
		AssertNil(err, fmt.Sprint(err))
		AssertContains(resp, "HTTP/1.1 400 Bad Request", "CONNECT requires an explicit port in "+target)
	}

	resp, err := TcpSendReceive(serverAddress, "CONNECT 1.2.3.4:80a HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT 1.2.3.4:80000000 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT 1.2a3.4:80 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT 1.2.4:80 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT [dead:beef::1234:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT [zyx:beef::1234]:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT dead:beef::1234:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request")

	resp, err = TcpSendReceive(serverAddress, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "name resolution not supported")
}

func HttpConnectUdpDraft03TargetTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	Log(vpp.Vppctl("test proxy server enable-masque-draft-03 fifo-size 512k server-uri http://%s", address))
	upstream := StartUdpEchoServer(s.HostAddr(), 0)
	defer upstream.Close()
	authority := upstream.LocalAddr().String()

	for _, target := range []string{"http://" + authority + "/", "https://" + authority + "/", "/tunnel",
		"masque://" + authority + "/extra", "masque://" + authority + "/?q=1", "masque://" + s.HostAddr() + "/"} {
		resp := http1ReadTargetHeaders(address, "CONNECT-UDP", target)
		AssertHttpStatus(resp, http.StatusBadRequest, target)
		AssertEqual(true, resp.Close, target)
	}

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "CONNECT-UDP masque://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", authority, address)
	AssertNil(err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT-UDP"})
	AssertNil(err)
	defer resp.Body.Close()
	AssertHttpStatus(resp, http.StatusSwitchingProtocols)

	// Draft-03 DATAGRAM capsules contain the UDP payload without a context ID.
	const payload = "draft-03 echo"
	const datagramCapsule http3.CapsuleType = 0
	var capsule bytes.Buffer
	AssertNil(http3.WriteCapsule(&capsule, datagramCapsule, []byte(payload)))
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = conn.Write(capsule.Bytes())
	AssertNil(err)
	capsuleType, echoed, err := http3.NewCapsuleParser(reader).Next()
	AssertNil(err)
	AssertEqual(datagramCapsule, capsuleType)
	data, err := io.ReadAll(echoed)
	AssertNil(err)
	AssertEqual(payload, string(data))
}

func HttpHeadersTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	transport := http.DefaultTransport
	transport.(*http.Transport).Proxy = nil
	transport.(*http.Transport).DisableKeepAlives = false
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Second * 30,
	}

	req, err := http.NewRequest("GET", "http://"+serverAddress+"/show/version", nil)
	AssertNil(err, fmt.Sprint(err))
	req.Header.Add("Accept", "text/xml")
	req.Header.Add("Accept-Language", "*")
	req.Header.Add("X&Name", "valid-token")
	req.Header.Add("Accept", "text/plain")
	req.Header.Add("Accept", "text/html")
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertHttpHeaderWithValue(resp, "Content-Type", "text/plain")
	data, err := io.ReadAll(resp.Body)
	AssertNil(err, fmt.Sprint(err))
	AssertNotContains(string(data), "<html>", "html content received instead of plain text")

	req2, err := http.NewRequest("GET", "http://"+serverAddress+"/show/version", nil)
	AssertNil(err, fmt.Sprint(err))
	req2.Header.Add("Accept", "text/html")
	resp2, err := client.Do(req2)
	AssertNil(err, fmt.Sprint(err))
	defer resp2.Body.Close()
	Log(DumpHttpResp(resp2, true))
	AssertHttpStatus(resp2, 200)
	AssertHttpHeaderWithValue(resp2, "Content-Type", "text/html")
	data2, err := io.ReadAll(resp2.Body)
	AssertNil(err, fmt.Sprint(err))
	AssertContains(string(data2), "<html>", "html content not received")

	/* test cleanup */
	client.CloseIdleConnections()
	for range 10 {
		o := vpp.Vppctl("show session verbose 2")
		if !strings.Contains(o, serverAddress+"->"+s.HostAddr()) {
			break
		}
		time.Sleep(1 * time.Second)
	}
}

func HttpMissingHostHeaderTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	requestLines := []string{
		"GET /show/version HTTP/1.1\r\n",
		"GET http://" + serverAddress + "/show/version HTTP/1.1\r\n",
		"CONNECT 1.2.3.4:443 HTTP/1.1\r\n",
	}
	for _, requestLine := range requestLines {
		for _, headers := range []string{"", "User-Agent: hs-test\r\n"} {
			request := requestLine + headers + "\r\n"
			resp, err := TcpSendReceive(serverAddress, request)
			AssertNil(err, fmt.Sprint(err))
			AssertContains(resp, "HTTP/1.1 400 Bad Request", fmt.Sprintf("missing Host accepted: %q", request))
		}
	}
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(0, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(2*len(requestLines), HttpStatTotal(stats, "responses sent 4xx"), stats)

	// Host field name is case-insensitive
	resp, err := TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nhOsT: "+serverAddress+"\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 200 OK")
	for _, values := range [][2]string{{serverAddress, ""}, {"", serverAddress}, {serverAddress, serverAddress}, {serverAddress, "other.example"}, {"", ""}} {
		By(fmt.Sprintf("duplicate Host %q", values))
		http1RejectHeaderRequest(serverAddress, "Host: "+values[0]+"\r\nhOsT: "+values[1]+"\r\n")
	}
}

func HttpInvalidHeadersTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	resp, err := TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nHost:"+serverAddress+"\r\nUser@Agent:test\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "'@' not allowed in field name")

	resp, err = TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nHost:"+serverAddress+"\r\nUser-Agent\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "incomplete field line not allowed")

	resp, err = TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nHost:"+serverAddress+"\r\n: test\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "empty field name not allowed")

	resp, err = TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nHost:"+serverAddress+"\rUser-Agent:test\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "invalid field line end not allowed")

	resp, err = TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nHost:"+serverAddress+"\nUser-Agent:test\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "invalid field line end not allowed")

	for _, value := range []string{"", "   "} {
		request := "GET /show/version HTTP/1.1\r\nHost:" + serverAddress +
			"\r\nX-Empty: " + value + "\r\n\r\n"
		resp, err = TcpSendReceive(serverAddress, request)
		AssertNil(err, fmt.Sprint(err))
		AssertContains(resp, "HTTP/1.1 200 OK", "empty ordinary field value should reach the application")
	}

	resp, err = TcpSendReceive(serverAddress, "GET /show/version HTTP/1.1\r\nHost:\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))
	AssertContains(resp, "HTTP/1.1 400 Bad Request", "empty Host value remains invalid")
}

func HeaderServerTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	vpp.Vppctl("http cli server uri http://" + serverAddress)

	client := NewHttpClient(defaultHttpTimeout, false)
	req, err := http.NewRequest("GET", "http://"+serverAddress+"/show/version", nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertHttpHeaderWithValue(resp, "Server", "http_cli_server")
	AssertHttpHeaderWithValue(resp, "Content-Type", "text/html")
}

func HttpConnTimeoutTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers debug keepalive-timeout 2"))

	req := "GET /version.json HTTP/1.1\r\nHost:" + serverAddress + "\r\nUser-Agent:test\r\n\r\n"
	conn, err := net.DialTimeout("tcp", serverAddress, time.Second*30)
	AssertNil(err, fmt.Sprint(err))
	defer conn.Close()
	err = conn.SetDeadline(time.Now().Add(time.Second * 30))
	AssertNil(err, fmt.Sprint(err))
	_, err = conn.Write([]byte(req))
	AssertNil(err, fmt.Sprint(err))
	reply := make([]byte, 1024)
	_, err = conn.Read(reply)
	AssertNil(err, fmt.Sprint(err))
	AssertContains(string(reply), "HTTP/1.1 200 OK")
	Log(vpp.Vppctl("show session verbose 2"))

	Log("waiting for close on the server side")
	time.Sleep(time.Second * 5)
	Log(vpp.Vppctl("show session verbose 2"))

	_, err = conn.Write([]byte(req))
	AssertNil(err, fmt.Sprint(err))
	reply = make([]byte, 1024)
	_, err = conn.Read(reply)
	AssertMatchError(err, io.EOF, "connection not closed by server")
	o := vpp.Vppctl("show http stats version 1")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections timeout"))
	AssertEqual(1, HttpStatTotal(o, "connections idle timeout"), o)
	AssertEqual(0, HttpStatTotal(o, "connections drain timeout"), o)
}

// Cover the request-line substates and retained HTTP/2 magic as well as headers
// with the same FIN, RST and inactivity-timeout matrix.
var http1PartialRequestPrefixes = []string{
	"G",
	"P",
	"PR",
	"\r",
	"\r\nG",
	"GET /version.json?x=a",
	"GET /version.json HTT",
	"GET /version.json HTTP/1.",
	"GET /version.json HTTP/1.1",
	"GET /version.json HTTP/1.1\r",
	"PRI * HTTP/2.0\r\n",
	"GET /version.json HTTP/1.1\r\n",
	"GET /version.json HTTP/1.1\r\nHost",
	"GET /version.json HTTP/1.1\r\nHost: ",
	"GET /version.json HTTP/1.1\r\nHost: example",
	"GET /version.json HTTP/1.1\r\nHost: example.com\r",
	"GET /version.json HTTP/1.1\r\nHost: example.com\r\n\r",
	"GET /version.json HTTP/1.1\r\nHost: example.com\r\nX-Incomplete:",
}

// HttpIncompleteHeadersTimeoutTest checks that stalled partial requests expire.
// Start a server with a two-second inactivity timeout, send each partial request,
// verify it initially waits, then stop sending and expect EOF or a TCP reset.
// Require one HTTP timeout per connection and no protocol errors.
func HttpIncompleteHeadersTimeoutTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers keepalive-timeout 2", address)
	partials := http1PartialRequestPrefixes
	type readResult struct {
		bytes int
		err   error
	}
	results := make([]readResult, len(partials))
	var pending sync.WaitGroup
	defer pending.Wait() // The deferred connection closes unblock reads on failure.
	for i, partial := range partials {
		Log("Checking inactivity timeout for partial request %q", partial)
		conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
		AssertNil(err)
		defer conn.Close()
		AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
		n, err := io.WriteString(conn, partial)
		AssertNil(err)
		AssertEqual(len(partial), n)

		// Partial input must wait for more data rather than fail immediately.
		AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
		var b [1]byte
		n, err = conn.Read(b[:])
		AssertEqual(0, n)
		timeout, ok := err.(net.Error)
		AssertEqual(true, ok && timeout.Timeout())
		AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))

		// Wait for this connection's inactivity timer while opening the next connection.
		pending.Go(func() {
			var reply [1]byte
			n, err := conn.Read(reply[:])
			results[i] = readResult{bytes: n, err: err}
		})
	}

	pending.Wait()
	for i, result := range results {
		AssertEqual(0, result.bytes)
		// TCP may reset on close because the partial request is still unread.
		AssertEqual(true, errors.Is(result.err, io.EOF) || errors.Is(result.err, syscall.ECONNRESET),
			fmt.Sprintf("partial request %q was not closed by the server: %v", partials[i], result.err))
	}
	stats := vpp.Vppctl("show http stats")
	AssertEqual(len(partials), HttpStatTotal(stats, "connections timeout"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"))
}

func HttpRejectedRequestDrainTimeoutTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers keepalive-timeout 4", address))
	baseline := vpp.Vppctl("show session")

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nMalformed\r\n\r\n")
	AssertNil(err)

	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	AssertNil(err)
	AssertHttpStatus(response, http.StatusBadRequest)
	AssertNil(response.Body.Close())
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err)

	tcpSession := func() string {
		return vpp.Vppctl("show session tcp %s->%s", address, conn.LocalAddr())
	}
	Eventually(tcpSession, 3*time.Second, 50*time.Millisecond).Should(
		And(ContainSubstring("FIN_WAIT_2"), ContainSubstring("App half-closed")),
		"TCP must remain half-closed after sending the error response")

	// A full disconnect clears the half-close flag while TCP is still waiting for the peer's FIN.
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	Eventually(func() string {
		_, err := io.WriteString(conn, "x")
		AssertNil(err)
		return tcpSession()
	}, 6*time.Second, 100*time.Millisecond).Should(
		And(ContainSubstring("FIN_WAIT_2"), Not(ContainSubstring("App half-closed"))),
		"HTTP must fully disconnect the TCP session before FIN_WAIT_2 expires")

	// Keep writing until TCP resets the connection.
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	Eventually(func() error {
		_, err := io.WriteString(conn, "x")
		return err
	}, defaultHttpTimeout, 50*time.Millisecond).Should(
		And(HaveOccurred(), SatisfyAny(MatchError(syscall.ECONNRESET), MatchError(syscall.EPIPE))),
		"TCP must close while the peer is still sending")

	Eventually(func() string {
		return vpp.Vppctl("show session")
	}, defaultHttpTimeout, 100*time.Millisecond).Should(Equal(baseline), "TCP and HTTP sessions must be freed")
	stats := vpp.Vppctl("show http stats")
	AssertEqual(1, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections timeout"), stats)
	stats = vpp.Vppctl("show http stats version 1")
	AssertEqual(1, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections drain timeout"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections idle timeout"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections closed"), stats)
}

func HttpReplyAfterPeerFinTest(s *Http1Suite) {
	httpReplyAfterPeerFin(s, false)
}

func HttpsReplyAfterPeerFinTest(s *Http1Suite) {
	httpReplyAfterPeerFin(s, true)
}

func httpReplyAfterPeerFin(s *Http1Suite, useTLS bool) {
	const sessionProbeTimeout = 3 * time.Second
	const readInterval = 500 * time.Millisecond
	const closeWaitBudget = 2*httpReplyCloseWait + defaultHttpTimeout
	vpp := s.Containers.Vpp.VppInstance
	port, scheme := s.Ports.Http, "tcp"
	if useTLS {
		port, scheme = s.Ports.Https, "https"
	}
	address := net.JoinHostPort(s.VppAddr(), port)
	// Fit the complete response in the transport FIFO and exceed the client receive window.
	payload := bytes.Repeat([]byte("HTTP reply data\n"), 16<<10)
	_, err := vpp.Container.Exec(false, "mkdir -p "+wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+"/reply.txt", string(payload)))
	AssertEmpty(vpp.Vppctl("http static server www-root %s uri %s://%s http1-only",
		wwwRootPath, scheme, address))
	baseline := vpp.Vppctl("show session")

	var peers []*net.TCPConn
	var pacedReply sync.WaitGroup
	defer func() {
		for _, tcp := range peers {
			tcp.Close()
		}
		pacedReply.Wait()
	}()
	open := func() (net.Conn, func() string) {
		dialer := net.Dialer{Timeout: defaultHttpTimeout, Control: func(_, _ string, raw syscall.RawConn) error {
			var sockErr error
			if err := raw.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<10)
			}); err != nil {
				return err
			}
			return sockErr
		}}
		conn, err := dialer.Dial("tcp", address)
		AssertNil(err)
		tcp := conn.(*net.TCPConn)
		peers = append(peers, tcp)
		AssertNil(tcp.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		if useTLS {
			secure := tls.Client(tlsCloseNotifyConn{tcp}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			AssertNil(secure.Handshake())
			conn = secure
		}
		_, err = fmt.Fprintf(conn, "GET /reply.txt HTTP/1.1\r\nHost: %s\r\n\r\n", address)
		AssertNil(err)
		AssertNil(tcp.CloseWrite(), "send TCP FIN after the request")
		return conn, func() string { return vpp.Vppctl("show session tcp %s->%s", address, tcp.LocalAddr()) }
	}
	replyQueued := And(ContainSubstring("CLOSE_WAIT"), ContainSubstring("FIN pending"))
	stalled := And(replyQueued, ContainSubstring("snd_wnd 0 "))

	stalledConn, stalledSession := open()
	Eventually(stalledSession, sessionProbeTimeout, 50*time.Millisecond).Should(stalled)

	conn, tcpSession := open()
	type closeWaitSnapshot struct {
		ack    uint64
		rcvNxt string
	}
	sequenceFields := regexp.MustCompile(`\bsnd_una ([0-9]+) snd_nxt [0-9]+ rcv_nxt ([0-9]+) `)
	readSequenceFields := func(g Gomega, snapshot string) closeWaitSnapshot {
		fields := sequenceFields.FindStringSubmatch(snapshot)
		g.Expect(fields).To(HaveLen(3), snapshot)
		ack, err := strconv.ParseUint(fields[1], 10, 32)
		g.Expect(err).NotTo(HaveOccurred())
		return closeWaitSnapshot{ack: ack, rcvNxt: fields[2]}
	}
	var initial closeWaitSnapshot
	// Leave time to start reading even if the session probe uses its full budget.
	Eventually(func(g Gomega) {
		snapshot := tcpSession()
		g.Expect(snapshot).To(stalled)
		initial = readSequenceFields(g, snapshot)
	}, sessionProbeTimeout, 50*time.Millisecond).
		Should(Succeed(), "VPP must receive FIN while response bytes are still queued and the window is shut")
	// Drain the paced reply while the other connection's window stays shut.
	pacedReply.Go(func() {
		defer GinkgoRecover()
		AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
		reader := bufio.NewReader(conn)
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		AssertEqual(int64(len(payload)), response.ContentLength)
		var got bytes.Buffer
		// Keep reads paced while polling VPP independently, so CLI latency
		// cannot stall the ACKs. Bound how much can be read before the probe ends.
		paceCtx, stopPacing := context.WithTimeout(context.Background(), closeWaitBudget+readInterval)
		AssertNil(conn.SetReadDeadline(time.Now().Add(closeWaitBudget + readInterval)))
		var pacing sync.WaitGroup
		var paceErr error
		defer func() {
			stopPacing()
			conn.SetReadDeadline(time.Now())
			pacing.Wait()
		}()
		pacing.Go(func() {
			ticker := time.NewTicker(readInterval)
			defer ticker.Stop()
			for {
				select {
				case <-paceCtx.Done():
					return
				case <-ticker.C:
					_, paceErr = io.CopyN(&got, response.Body, 4<<10)
					if paceErr != nil {
						return
					}
				}
			}
		})
		// The CLI displays rcv_nxt relative to irs. After FIN the receive
		// sequence is fixed and CLOSE_WAIT uses irs to record snd_una on
		// each rearm, so changes in this field mark handled timer expiries.
		lastRcvNxt := initial.rcvNxt
		rearms := 0
		Eventually(func(g Gomega) {
			snapshot := tcpSession()
			g.Expect(snapshot).To(replyQueued)
			state := readSequenceFields(g, snapshot)
			if state.rcvNxt != lastRcvNxt {
				rearms++
				lastRcvNxt = state.rcvNxt
			}
			g.Expect(rearms).To(BeNumerically(">=", 2))
			g.Expect(state.ack).To(BeNumerically(">", initial.ack))
			g.Expect(snapshot).To(stalled)
		}, closeWaitBudget, 250*time.Millisecond).
			Should(Succeed(), "VPP must handle two CLOSE_WAIT expiries while the reply is still queued")
		stopPacing()
		pacing.Wait()
		AssertNil(paceErr, "pace the reply until both CLOSE_WAIT timer rearms")
		AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
		_, err = io.Copy(&got, response.Body)
		AssertNil(err)
		AssertEqual(true, bytes.Equal(payload, got.Bytes()), "complete reply with ongoing ACKs, got %d bytes", got.Len())
		AssertNil(response.Body.Close())
		_, err = reader.ReadByte()
		AssertEqual(io.EOF, err, "the completed response must be followed by EOF")
	})

	closeWaitTimeouts := func() int {
		return tcpStatTotal(vpp.Vppctl("show tcp stats"), "timeout close-wait w/data")
	}
	// ACK progress before the window shuts can rearm the close-wait timer once.
	Eventually(closeWaitTimeouts, closeWaitBudget, 100*time.Millisecond).
		Should(BeNumerically(">", 0), "leave the window shut until TCP expires")

	AssertNil(stalledConn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	reader := bufio.NewReader(stalledConn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	AssertEqual(int64(len(payload)), response.ContentLength)
	received, err := io.Copy(io.Discard, response.Body)
	AssertEqual(true, received < int64(len(payload)), "a client that stalls across the deadline receives a short reply")
	AssertNotNil(err)
	AssertEqual(false, errors.Is(err, os.ErrDeadlineExceeded), "the peer must terminate the stalled reply")
	pacedReply.Wait()
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(baseline), "both reply sessions must be freed while the client sockets are open")
	AssertEqual(1, closeWaitTimeouts(), "only the stalled reply should time out")
	stats := vpp.Vppctl("show http stats version 1")
	AssertEqual(2, HttpStatTotal(stats, "connections closed"), stats)
	AssertEqual(2, HttpStatTotal(stats, "connections transport closed"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections reset by peer"), stats)
}

func HttpDelayedReplyAfterPeerFinTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	if vpp.CpuConfig.NumWorkers > 0 {
		Skip("the delayed test URL handler uses a main-thread timer wheel")
	}
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers", address))
	AssertEmpty(vpp.Vppctl("test-url-handler enable"))
	baseline := vpp.Vppctl("show session")
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	var quietRead sync.WaitGroup
	defer func() {
		conn.Close()
		quietRead.Wait()
	}()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "GET /test_delayed HTTP/1.1\r\nHost: %s\r\n\r\n", address)
	AssertNil(err)
	AssertNil(conn.(*net.TCPConn).CloseWrite())
	reader := bufio.NewReader(conn)
	AssertNil(conn.SetReadDeadline(time.Now().Add(1100 * time.Millisecond)))
	var quietErr error
	quietRead.Go(func() { _, quietErr = reader.Peek(1) })

	// A relative send sequence of 1 accounts for the SYN.
	Eventually(func() string {
		return vpp.Vppctl("show session tcp %s->%s", address, conn.LocalAddr())
	}, 3*time.Second, 50*time.Millisecond).
		Should(And(ContainSubstring("CLOSE_WAIT"), ContainSubstring(" snd_nxt 1 ")),
			"VPP must receive FIN before sending any response data")
	quietRead.Wait()
	AssertMatchError(quietErr, os.ErrDeadlineExceeded, "the handler must pause before sending any byte")
	AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	AssertNil(err)
	AssertHttpStatus(response, http.StatusOK)
	AssertHttpBody(response, "delayed data")
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err)
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(baseline))
}

func HttpIgnoreH2UpgradeTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers"))

	transport := http.DefaultTransport
	transport.(*http.Transport).Proxy = nil
	transport.(*http.Transport).DisableKeepAlives = false
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Second * 30,
	}

	req, err := http.NewRequest("GET", "http://"+serverAddress+"/version.json", nil)
	AssertNil(err, fmt.Sprint(err))
	req.Header.Add("Connection", "Upgrade")
	req.Header.Add("Upgrade", "HTTP/2.0")
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertHttpHeaderNotPresent(resp, "Upgrade")
}

func HttpSendGetAndCloseTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Http

	vpp.Container.Exec(false, "mkdir -p "+wwwRootPath)
	content := "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	err := vpp.Container.CreateFile(wwwRootPath+"/index.html", content)
	AssertNil(err, fmt.Sprint(err))
	Log(vpp.Vppctl("http static server www-root " + wwwRootPath + " uri tcp://" + serverAddress + " private-segment-size 256m"))

	err = TcpSendAndClose(serverAddress, "GET http://www.example.com/index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
	AssertNil(err, fmt.Sprint(err))

	// mostly to verify that vpp is still up
	o := vpp.Vppctl("show session verbose proto http")
	Log(o)
	AssertNotContains(o, "established")
}

func HttpTsFifoMemPressureMWTest(s *Http1Suite) {
	var httpConfig Stanza
	httpConfig.NewStanza("http").Append("first-segment-size 4m").Append("add-segment-size 4m").Close()
	s.CpusPerVppContainer = 2

	s.SetupTest(httpConfig)
	vpp := s.Containers.Vpp.VppInstance
	vpp.Container.Exec(false, "mkdir -p "+wwwRootPath)
	serverAddress := "http://" + s.VppAddr() + ":" + s.Ports.Http
	resourceName := "/test_file_10M"
	url := serverAddress + resourceName

	fileName := wwwRootPath + resourceName
	Log(vpp.Container.Exec(false, "fallocate -l 10MB "+fileName))
	Log(vpp.Container.Exec(false, "ls -la "+fileName))
	Log(vpp.Vppctl("http static server cache-size 128m www-root " + wwwRootPath + " uri " + serverAddress))

	s.Containers.Curl.ExtraRunningArgs = fmt.Sprintf("/usr/bin/slow_reader.sh %s 1M 15", url)
	s.Containers.Curl.Run()
	Log(vpp.Vppctl("show session"))
	stdout, _ := s.Containers.Curl.GetOutput()
	Log(stdout)
}

func HttpTpsTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverUri := "http://" + s.VppAddr() + ":" + s.Ports.Http
	serverUriHttps := "https://" + s.VppAddr() + ":" + s.Ports.Https
	url := serverUri + "/test_file_10M"
	baseline := vpp.Vppctl("show session")

	Log(vpp.Vppctl("http tps uri %s", serverUri))
	o := vpp.Vppctl("show http tps")
	Log(o)
	AssertContains(o, "listeners: 1")
	o = vpp.Vppctl("show http tps listeners")
	Log(o)
	AssertContains(o, serverUri)
	Log(vpp.Vppctl("http tps listener add uri %s", serverUriHttps))
	o = vpp.Vppctl("show http tps")
	Log(o)
	AssertContains(o, "listeners: 2")
	o = vpp.Vppctl("show http tps listeners")
	Log(o)
	AssertContains(o, serverUriHttps)
	Log(vpp.Vppctl("http tps listener add uri %s h3", serverUriHttps))
	o = vpp.Vppctl("show http tps")
	Log(o)
	AssertContains(o, "listeners: 3")
	o = vpp.Vppctl("show http tps listeners")
	Log(o)
	AssertContains(o, serverUriHttps+"[h3]")
	Log(vpp.Vppctl("http tps listener del uri %s h3", serverUriHttps))
	o = vpp.Vppctl("show http tps")
	Log(o)
	AssertContains(o, "listeners: 2")
	o = vpp.Vppctl("show http tps listeners")
	Log(o)
	AssertNotContains(o, serverUriHttps+"[h3]")
	AssertContains(o, serverUriHttps)
	Log(vpp.Vppctl("http tps listener del uri %s", serverUriHttps))
	o = vpp.Vppctl("show http tps")
	Log(o)
	AssertContains(o, "listeners: 1")
	o = vpp.Vppctl("show http tps listeners")
	Log(o)
	AssertContains(o, serverUri)
	AssertNotContains(o, serverUriHttps)

	client := NewHttpClient(defaultHttpTimeout, false)
	// Leave the connection open for server disable to close.
	client.Transport.(*http.Transport).DisableKeepAlives = false
	defer client.CloseIdleConnections()
	req, err := http.NewRequest("GET", url, nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
	AssertEqual(false, resp.Close)
	AssertHttpContentLength(resp, 10<<20)
	AssertHttpHeaderWithValue(resp, "Content-Type", "application/octet-stream")
	AssertHttpHeaderWithValue(resp, "Cache-Control", "no-store, no-cache, max-age=0, no-transform")
	_, err = io.ReadAll(resp.Body)
	AssertNil(err, fmt.Sprint(err))

	Log(vpp.Vppctl("http tps disable"))
	o = vpp.Vppctl("show app")
	AssertNotContains(o, "http_tps")
	awaitHTTP1CLI(vpp, defaultHttpTimeout, Equal(baseline), "show session")

	Log(vpp.Vppctl("http tps fifo-size 4M private-segment-size 256M"))
	o = vpp.Vppctl("show http tps")
	Log(o)
	AssertContains(o, "listeners: 0")
}

func tpsReq(url string, timeout time.Duration) {
	client := NewHttpClient(timeout, false)
	req, err := http.NewRequest("GET", url, nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	AssertHttpStatus(resp, 200)
	_, err = io.ReadAll(resp.Body)
	AssertNil(err, fmt.Sprint(err))
}

func HttpTpsMemLeakTest(s *Http1Suite) {
	s.SkipUnlessLeakCheck()

	vpp := s.Containers.Vpp.VppInstance
	serverUri := "http://" + s.VppAddr() + ":" + s.Ports.Http
	url := serverUri + "/test_file_10M"

	/* no goVPP less noise */
	vpp.Disconnect()

	Log(vpp.Vppctl("http tps uri %s", serverUri))

	/* warmup requests (FIB, pool allocations) */
	for range 5 {
		time.Sleep(time.Second * 1)
		tpsReq(url, defaultHttpTimeout)
	}

	/* let's give it some time to clean up sessions, so pool elements can be reused and we have less noise */
	time.Sleep(time.Second * 12)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	/* do couple of requests */
	for range 5 {
		time.Sleep(time.Second * 1)
		tpsReq(url, defaultHttpTimeout)
	}

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 12)

	traces2, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)
}

// HttpFragmentedHeadersTest checks that valid requests can span receive events.
// Send a long URI query and large headers in fragments, splitting tokens and CRLF,
// and repeat on the same connection. Expect no response until headers complete,
// then a 200 response for each request, counted once, with no protocol errors.
func HttpFragmentedHeadersTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers fifo-size 64k", address)
	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	reader := bufio.NewReader(conn)

	// Repeat on the same connection to check that retrying header parsing does
	// not leave stale offsets or headers for the next request.
	for range 2 {
		fragments := []string{
			"\r", "\nG", "ET /version.json?padding=", strings.Repeat("x", 16*1024),
			" HTTP/1.", "1\r", "\n", "Host", ":", " ", address, "\r", "\n",
			"X-Large: ", strings.Repeat("x", 16*1024), "\r", "\nX-Last", ": ", "value", "\r", "\n", "\r", "\n",
		}
		for i, fragment := range fragments {
			AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
			n, err := io.WriteString(conn, fragment)
			AssertNil(err)
			AssertEqual(len(fragment), n)
			if i == len(fragments)-1 {
				break
			}
			// Give VPP time to process each fragment and verify it neither
			// responds nor closes the connection before the final CRLF.
			AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
			var b [1]byte
			n, err = conn.Read(b[:])
			AssertEqual(0, n, fmt.Sprintf("fragment %d (%q): received %q, err %v", i, fragment, b[:n], err))
			timeout, ok := err.(net.Error)
			AssertEqual(true, ok && timeout.Timeout(), fmt.Sprintf("fragment %d: %v", i, err))
		}
		AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
		response, err := http.ReadResponse(reader, nil)
		AssertNil(err)
		AssertHttpStatus(response, http.StatusOK)
		body, err := io.ReadAll(response.Body)
		AssertNil(err)
		AssertNil(response.Body.Close())
		AssertContains(string(body), "build_date")
	}
	stats := vpp.Vppctl("show http stats")
	AssertEqual(2, HttpStatTotal(stats, "requests received"))
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"))
}

// Keep the server connection open until VPP closes it, so a server-side close
// cannot hide a client that is stuck waiting for incomplete headers.
func http1RawResponse(s *Http1Suite, fragments []string, expectRejection bool,
	closeWrite ...bool) string {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Http)
	listener, err := net.Listen("tcp", address)
	AssertNil(err)
	defer listener.Close()
	done := make(chan error)
	go func() {
		defer GinkgoRecover()
		defer close(done)
		conn, err := listener.Accept()
		AssertNil(err)
		defer conn.Close()
		AssertNil(conn.SetDeadline(time.Now().Add(30 * time.Second)))
		request, err := http.ReadRequest(bufio.NewReader(conn))
		AssertNil(err)
		AssertNil(request.Body.Close())
		for i, fragment := range fragments {
			n, err := io.WriteString(conn, fragment)
			// A full-FIFO rejection can close the connection before the
			// writer finishes sending bytes beyond the usable TCP window.
			if err != nil && expectRejection {
				timeout, ok := err.(net.Error)
				AssertEqual(false, ok && timeout.Timeout())
				return
			}
			AssertNil(err)
			AssertEqual(len(fragment), n)
			if i < len(fragments)-1 {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if len(closeWrite) > 0 && closeWrite[0] {
			AssertNil(conn.(*net.TCPConn).CloseWrite())
		}
		var b [1]byte
		_, err = conn.Read(b[:])
		if expectRejection {
			AssertNotNil(err)
			timeout, ok := err.(net.Error)
			AssertEqual(false, ok && timeout.Timeout())
		} else {
			AssertEqual(io.EOF, err)
		}
	}()
	output := s.Containers.Vpp.VppInstance.Vppctl("http cli client fifo-size 64 uri http://%s/test", address)
	AssertChannelClosed(30*time.Second, done)
	return output
}

// HttpClientFragmentedHeadersTest checks client parsing of fragmented responses.
// Have a raw TCP server split a long status line, large headers, and the body,
// then send a separate response with an empty header section split across writes.
// Expect the complete body or 404 status, each response counted once, and no protocol errors.
func HttpClientFragmentedHeadersTest(s *Http1Suite) {
	body := "fragmented response body"
	fragments := []string{
		"H", "TTP/1.1 200 ", strings.Repeat("x", 4*1024), "\r", "\n",
		"Content-Len", "gth:", " ", fmt.Sprint(len(body)), "\r", "\n",
		"X-Large: ", strings.Repeat("x", 16*1024), "\r", "\nX-Last", ": ", "value", "\r", "\n", "\r",
		"\n" + body[:8], body[8:],
	}
	AssertContains(http1RawResponse(s, fragments, false), body)

	// No header fields: both bytes of the empty header section arrive later
	// than the complete status line. Use an error status with no response body.
	output := http1RawResponse(s, []string{"HTTP/1.1 404 Not Found\r\n", "\r", "\n"}, false)
	AssertContains(output, "request failed, response code:")
	AssertContains(output, "404")
	// Cross bounded lookahead edges in both status-line and header scans,
	// with the complete body already available in the same transport burst.
	for _, boundary := range []int{253, 254, 255, 256, 257} {
		fields := fmt.Sprintf("Content-Length: %d\r\nX-Pad: ", len(body))
		fields += strings.Repeat("x", boundary-len(fields))
		output := http1RawResponse(s, []string{"HTTP/1.1 200 OK\r\n" + fields + "\r\n\r\n" + body}, false)
		AssertContains(output, body)
	}
	for _, boundary := range []int{255, 256, 257} {
		line := "HTTP/1.1 200 "
		line += strings.Repeat("x", boundary-len(line)) + "\r\n"
		fields := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body))
		AssertContains(http1RawResponse(s, []string{line + fields + body}, false), body)
	}
	stats := s.Containers.Vpp.VppInstance.Vppctl("show http stats")
	AssertEqual(10, HttpStatTotal(stats, "responses received"))
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"))
}

// The HTTP transport's default RX FIFO size (http_transport_init).
const http1TransportFifoSize = 512 * 1024

// HttpIncompleteHeadersFullFifoTest checks prompt rejection when no more header bytes can arrive.
// Start a server and fill its usable transport RX capacity with an unfinished
// request line, header name, or header value. Expect a 431 response before the
// client deadline and one protocol error for each rejected connection.
func HttpIncompleteHeadersFullFifoTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http cli server uri http://%s", address)
	for _, prefix := range []string{
		"GET /",
		"GET /show/version HTTP/1.1\r\nHost: example.com\r\nX-Long-Name",
		"GET /show/version HTTP/1.1\r\nHost: example.com\r\nX-Long-Value: ",
	} {
		conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
		AssertNil(err)
		func() {
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
			message := prefix + strings.Repeat("x", http1TransportFifoSize-len(prefix))
			n, err := io.WriteString(conn, message)
			if err != nil {
				// The server can reject the request before all queued bytes
				// have been sent. Still require its 431 response below.
				timeout, ok := err.(net.Error)
				AssertEqual(false, ok && timeout.Timeout())
			} else {
				AssertEqual(len(message), n)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			AssertNil(err)
			AssertHttpStatus(response, http.StatusRequestHeaderFieldsTooLarge)
			AssertNil(response.Body.Close())
		}()
	}
	const counter = "header limit rejections"
	stats := vpp.Vppctl("show http stats")
	AssertEqual(3, HttpStatTotal(stats, counter), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	stats = vpp.Vppctl("show http stats version 1")
	AssertEqual(0, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(3, HttpStatTotal(stats, "responses sent"), stats)
	AssertEqual(3, HttpStatTotal(stats, "responses sent 4xx"), stats)
	for version := 2; version <= 3; version++ {
		stats = vpp.Vppctl("show http stats version %d", version)
		AssertEqual(0, HttpStatTotal(stats, counter), stats)
	}
	var threadSum uint64
	for thread := 0; thread <= vpp.CpuConfig.NumWorkers; thread++ {
		stats = vpp.Vppctl("show http stats version 1 thread %d", thread)
		counts := StatTableValues(stats, counter)
		AssertEqual(2, len(counts), stats)
		AssertEqual(uint64(3), counts[0], stats)
		threadSum += counts[1]
	}
	AssertEqual(uint64(3), threadSum)
	AssertContains(vpp.Vppctl("show http stats version 4"), "out of range")
	AssertEmpty(vpp.Vppctl("clear http stats"))
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats version 1"), counter))
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats"), counter))
}

// HttpClientIncompleteHeadersFullFifoTest checks the corresponding client rejection path.
// Have a raw TCP server fill the client's usable transport RX capacity with an
// unfinished status line, header name, or header value, then wait for VPP to close.
// Expect the transport to close and record one header limit rejection per connection.
func HttpClientIncompleteHeadersFullFifoTest(s *Http1Suite) {
	for _, prefix := range []string{
		"HTTP/1.1 200 ",
		"HTTP/1.1 200 OK\r\nX-Long-Name",
		"HTTP/1.1 200 OK\r\nX-Long-Value: ",
	} {
		message := prefix + strings.Repeat("x", http1TransportFifoSize-len(prefix))
		output := http1RawResponse(s, []string{message}, true)
		AssertContains(output, "transport closed")
		AssertNotContains(output, "timeout")
	}
	stats := s.Containers.Vpp.VppInstance.Vppctl("show http stats version 1")
	AssertEqual(3, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
}

// HttpPartialRequestPeerResetTest checks that a reset during the first partial
// request does not notify the application before its session is accepted.
func HttpPartialRequestPeerResetTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers", address)
	for i, partial := range http1PartialRequestPrefixes {
		Log("Checking RST for partial request %q", partial)
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
			_, err = io.WriteString(conn, partial)
			AssertNil(err)
			AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
			var b [1]byte
			n, readErr := conn.Read(b[:])
			AssertEqual(0, n)
			timeout, ok := readErr.(net.Error)
			AssertEqual(true, ok && timeout.Timeout(), fmt.Sprint(readErr))
			AssertNil(conn.(*net.TCPConn).SetLinger(0))
			AssertNil(conn.Close())
		}()
		var stats string
		var resets int
		for range 20 {
			stats = vpp.Vppctl("show http stats")
			resets = HttpStatTotal(stats, "connections reset by peer")
			if resets == i+1 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		AssertEqual(i+1, resets)
		AssertEqual(0, HttpStatTotal(stats, "connections accepted"))
		AssertEqual(0, HttpStatTotal(stats, "connections protocol error"))
	}
}

// HttpPartialRequestPeerFinTest checks that FIN during an unaccepted request
// closes promptly and frees the pending session without notifying the app.
func HttpPartialRequestPeerFinTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers", address)
	baseline := vpp.Vppctl("show session")
	for _, partial := range http1PartialRequestPrefixes {
		Log("Checking FIN for partial request %q", partial)
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
			n, err := io.WriteString(conn, partial)
			AssertNil(err)
			AssertEqual(len(partial), n)

			// Give RX processing time to stage the unpublished bytes. The
			// server must wait for more input until the peer sends FIN.
			AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
			var b [1]byte
			n, err = conn.Read(b[:])
			AssertEqual(0, n)
			timeout, ok := err.(net.Error)
			AssertEqual(true, ok && timeout.Timeout(), fmt.Sprint(err))
			AssertNil(conn.(*net.TCPConn).CloseWrite())
			AssertNil(conn.SetReadDeadline(time.Now().Add(2 * time.Second)))
			n, err = conn.Read(b[:])
			AssertEqual(0, n)
			AssertEqual(io.EOF, err)
		}()

		// Include the pending application session in the cleanup check,
		// not just the transport connection observed by the peer.
		var sessions string
		for range 20 {
			sessions = vpp.Vppctl("show session")
			if sessions == baseline {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		AssertEqual(baseline, sessions)
	}
	stats := vpp.Vppctl("show http stats")
	AssertEqual(0, HttpStatTotal(stats, "connections accepted"))
	AssertEqual(0, HttpStatTotal(stats, "connections timeout"))
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"))
}

// HttpPartialRequestListenerRemovedTest checks that completing a partial first
// request cannot accept a session after its listener has been removed.
func HttpPartialRequestListenerRemovedTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	// Keep another listener so removing the tested listener does not detach
	// the app and close its sessions through the application cleanup path.
	otherAddress := net.JoinHostPort(s.VppAddr(), s.Ports.Https)
	AssertEqual("", vpp.Vppctl("http cli server uri http://%s", otherAddress))
	baseline := vpp.Vppctl("show session")
	request := "GET /show/version HTTP/1.1\r\nHost: example.com\r\n\r\n"
	for _, split := range []int{
		len("GET /show/"),
		strings.Index(request, "Host"),
		strings.Index(request, "Host") + 2,
		len(request) - 4,
		len(request) - 1,
	} {
		Log("Removing listener after partial request %q", request[:split])
		AssertEqual("", vpp.Vppctl("http cli server listener add uri http://%s", address))
		func() {
			conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
			_, err = io.WriteString(conn, request[:split])
			AssertNil(err)
			AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
			var b [1]byte
			n, err := conn.Read(b[:])
			AssertEqual(0, n)
			timeout, ok := err.(net.Error)
			AssertEqual(true, ok && timeout.Timeout(), fmt.Sprint(err))
			// Earlier removals can still have a pending HTTP session. Match
			// the accepting session to this connection's TCP session.
			tcp := vpp.Vppctl("show session tcp %s->%s", address, conn.LocalAddr())
			tcpID, _, found := strings.Cut(strings.TrimSpace(tcp), "][T]")
			AssertEqual(true, found, tcp)
			tcpID = strings.TrimPrefix(tcpID, "[")
			thread, _, found := strings.Cut(tcpID, ":")
			AssertEqual(true, found, tcp)
			accepting := vpp.Vppctl("show session verbose 2 thread %s proto http state accepting", thread)
			AssertContains(strings.Join(strings.Fields(accepting), " ")+" ", " ts "+tcpID+" ", accepting)

			AssertEqual("", vpp.Vppctl("http cli server listener del uri http://%s", address))
			AssertNotContains(vpp.Vppctl("show session verbose proto http state listening"), address)
			_, err = io.WriteString(conn, request[split:])
			AssertNil(err)
			AssertNil(conn.SetReadDeadline(time.Now().Add(2 * time.Second)))
			n, err = conn.Read(b[:])
			AssertEqual(0, n, "removed listener must not receive a request or send a response")
			AssertEqual(io.EOF, err)
		}()
	}
	// Run the listener-removal cases while earlier connections are in
	// TIME_WAIT. Once the last connection is closed, check that every TCP
	// session and its pending HTTP session were freed.
	var sessions string
	for range 75 {
		sessions = vpp.Vppctl("show session")
		if sessions == baseline {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	AssertEqual(baseline, sessions, "pending transport and app sessions must be freed")
	stats := vpp.Vppctl("show http stats")
	AssertEqual(0, HttpStatTotal(stats, "connections accepted"))
	AssertEqual(0, HttpStatTotal(stats, "responses sent"))
	AssertEqual(0, HttpStatTotal(stats, "connections timeout"))
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"))

	// The application and its other listener remain usable.
	client := NewHttpClient(defaultHttpTimeout, false)
	defer client.CloseIdleConnections()
	response, err := client.Get("http://" + otherAddress + "/show/version")
	AssertNil(err)
	defer response.Body.Close()
	AssertHttpStatus(response, http.StatusOK)
	_, err = io.Copy(io.Discard, response.Body)
	AssertNil(err)
	AssertEqual(1, HttpStatTotal(vpp.Vppctl("show http stats"), "connections accepted"))
}

// HttpClientPartialResponseFinTest checks that FIN during response headers
// closes the pending request promptly instead of waiting for its timeout.
func HttpClientPartialResponseFinTest(s *Http1Suite) {
	output := http1RawResponse(s, []string{"HTTP/1.1 200 OK\r\n"}, true, true)
	AssertContains(output, "transport closed")
	AssertNotContains(output, "timeout")
	AssertEqual(1, HttpStatTotal(s.Containers.Vpp.VppInstance.Vppctl("show http stats"), "connections protocol error"))
}

// HttpHeaderListSizeLimitTest checks request and response boundaries with the
// final empty line arriving together, separately, or with CR and LF split.
func HttpHeaderListSizeLimitTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers", address)

	const limit = 128
	fragments := func(prefix, body string, split int) []string {
		switch split {
		case 0:
			return []string{prefix + "\r\n" + body}
		case 1:
			return []string{prefix, "\r\n" + body}
		default:
			return []string{prefix + "\r", "\n" + body}
		}
	}
	for _, size := range []int{limit - 1, limit, limit + 1} {
		for split := range 3 {
			Log("request headers: %d bytes, terminator split %d", size, split)
			func() {
				conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
				AssertNil(err)
				defer conn.Close()
				fields := "Host: example.com\r\nX-Limit: "
				fields += strings.Repeat("x", size-len(fields)-2) + "\r\n"
				AssertEqual(size, len(fields))
				parts := fragments("GET /version.json HTTP/1.1\r\n"+fields, "", split)
				if size > limit {
					// Reject oversized fields without waiting for a missing terminator.
					parts = parts[:1]
				}
				for i, part := range parts {
					AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
					_, err = io.WriteString(conn, part)
					AssertNil(err)
					if i < len(parts)-1 {
						AssertNil(conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
						var b [1]byte
						n, readErr := conn.Read(b[:])
						AssertEqual(0, n)
						timeout, ok := readErr.(net.Error)
						AssertEqual(true, ok && timeout.Timeout(), fmt.Sprint(readErr))
					}
				}
				AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
				response, err := http.ReadResponse(bufio.NewReader(conn), nil)
				AssertNil(err)
				status := http.StatusOK
				if size > limit {
					status = http.StatusRequestHeaderFieldsTooLarge
				}
				AssertHttpStatus(response, status)
				AssertNil(response.Body.Close())
			}()

			Log("response headers: %d bytes, terminator split %d", size, split)
			body := "limit-ok"
			fields := fmt.Sprintf("Content-Length: %d\r\nX-Limit: ", len(body))
			fields += strings.Repeat("x", size-len(fields)-2) + "\r\n"
			AssertEqual(size, len(fields))
			parts := fragments("HTTP/1.1 200 OK\r\n"+fields, body, split)
			if size > limit {
				parts = parts[:1]
			}
			output := http1RawResponse(s, parts, size > limit)
			if size > limit {
				AssertContains(output, "transport closed")
				AssertNotContains(output, "timeout")
			} else {
				AssertEqual(body, strings.TrimSpace(output))
			}
		}
	}
}

// HttpOversizedHeaderNameTest checks that an overflowing u16 name length
// cannot make a long name match the Content-Length prefix.
func HttpOversizedHeaderNameTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	vpp.Vppctl("http static server uri tcp://%s url-handlers", address)

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	request := "GET /version.json HTTP/1.1\r\nHost: example.com\r\nContent-Length" +
		strings.Repeat("x", 65536) + ": invalid\r\n\r\n"
	_, err = io.WriteString(conn, request)
	AssertNil(err)
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	AssertNil(err)
	AssertHttpStatus(response, http.StatusRequestHeaderFieldsTooLarge)
	AssertNil(response.Body.Close())
}
