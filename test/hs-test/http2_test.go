package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/edwarnicke/exechelper"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	. "fd.io/hs-test/infra"
)

func init() {
	RegisterH2Tests(Http2TcpGetTest, Http2TcpPostTest, Http2MultiplexingTest, Http2TlsTest, Http2ContinuationTxTest,
		Http2ServerMemLeakTest, Http2ClientGetTest, Http2ClientPostTest, Http2ClientPostPtrTest, Http2ClientGetRepeatTest,
		Http2ClientMultiplexingTest, Http2ClientH2cTest, Http2ClientHostHeaderTest, Http2ClientContinuationH2cTest, Http2ClientNoContentLengthTest, Http2ServerExtraDataTest,
		Http2ClientMemLeakTest, Http2ClientClosedHeadersTest, Http2ServerDeferredCleanupTest,
		Htttp2TlsNoAlpnTest, Http2TcpClientCloseDuringHandshakeTest, Http2ClientInvalidPrefaceTest, Http2ClientCloseBeforeSettingsTest,
		Http2PseudoHeadersTest, Http2ResponsePseudoHeadersTest, Http2MethodsTest, Http2MethodsClientTest,
		Http2HeadClientReuseTest, Http2InterimResponsesTest, Http2HeadContentLengthTest,
		Http2ExpectContinueClientTest, Http2ExpectContinueServerTest, Http2ExpectContinueServerLifecycleTest,
		Http2ClientStreamingBodyTest, Http2ClientStreamingAbortTest,
		Http2ClientStreamingFinalResetTest, Http2ClientKnownLengthFinalResetTest, Http2ClientStreamingBodylessTest,
		Http2ServerStreamingBodyTest, Http2ServerStreamingPaddingTest,
		Http2ServerStreamingMultiplexingTest, Http2ServerStreamingLengthTest,
		Http2ServerStreamingRejectedTest, Http2RefusedHeadersTest, Http2ContinuationTooLargeTest, Http2InitialSettingsWindowTest,
		Http2GoAwayDrainPeerFinTest, Http2GoAwayReceivedTest, Http2PeerStreamLimitTest,
		Http2ClientStreamingTxTest, Http2ClientStreamingTxWindowTest,
		Http2ClientPutStreamingTest, Http2ClientPutRedirectTest, Http2ServerStreamingTxTest,
		Http2ServerStreamingTxWindowTest, Http2ServerStreamingTxEOFWindowTest, Http2ClientStreamingTxReplyTest,
		Http2HeadStreamingTxReplyTest, Http2ClientFixedTxReplyTest,
		Http2ClientQueuedRequestAfterResetTest, Http2ClientQueuedRequestAfterUploadTest, Http2ClientQueuedRequestFlushTest,
		Http2ClientQueuedRequestAfterCancelTest,
		Http2ClientStreamingTxCancelTest,
		Http2ClientStreamingTxContinuationTest, Http2ServerStreamingTxResetTest, Http2InvalidStreamFrameStatsTest,
		Http2StreamingTxTlsTest, Http2ServerStreamingTxExchangeTest,
		Http2ClientTrailersTest, Http2ClientEmptyTrailersRepeatTest, Http2ServerTrailersTest, Http2TrailerErrorsTest,
		Http2StreamingInteropTest, Http2ServerStreamingInteropTest, Http2ClientTrailerAbortTest)
	RegisterH2MWTests(Http2MultiplexingMWTest, Http2ClientMultiplexingMWTest, Http2TsFifoMemPressureMWTest,
		Http2StreamingInteropMWTest, Http2StreamingExchangeMWTest, Http2StreamingMultiplexingMWTest)
	RegisterVethsSuite("VethsSuiteHttp2", Http2CliTlsTest, Http2ClientContinuationTest, Http2ClientPostFormTest, Http2ClientPostFormPtrTest)

	var streamLimitConfig Stanza
	streamLimitConfig.NewStanza("http").NewStanza("http2").Append("max-concurrent-streams 1").Close().Close()
	SetHttp2TestStartupConfig(streamLimitConfig, Http2RefusedHeadersTest)
	var timeWaitConfig Stanza
	timeWaitConfig.NewStanza("tcp").Append("timewait-time 5").Close()
	SetHttp2TestStartupConfig(timeWaitConfig, Http2ClientMultiplexingTest, Http2GoAwayDrainPeerFinTest)
}

func Http2TcpClientCloseDuringHandshakeTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http static server uri http://" + serverAddress + " url-handlers debug"))

	conn, err := net.DialTimeout("tcp", serverAddress, time.Second*30)
	AssertNil(err)
	err = conn.SetDeadline(time.Now().Add(time.Second * 30))
	AssertNil(err)
	_, err = conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	AssertNil(err)
	conn.Close()
	time.Sleep(2 * time.Second)
	o := vpp.Vppctl("show http")
	AssertContains(o, "Thread 0: ctx pool 2/", "http ctx not cleanup")
	o = vpp.Vppctl("show session verbose 2")
	Log(o)
	AssertContains(o, "Thread 0: active sessions 2", "http sessions not cleanup")
}

func Http2ClientInvalidPrefaceTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	listener, _ := httpExpectListen(s.HostAddr(), "", false)
	defer listener.Close()
	done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			return err
		}
		if string(preface) != http2.ClientPreface {
			return fmt.Errorf("unexpected client preface %q", preface)
		}
		framer := http2.NewFramer(conn, conn)
		if err := framer.WritePing(false, [8]byte{}); err != nil {
			return err
		}
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return err
			}
			if goaway, ok := frame.(*http2.GoAwayFrame); ok {
				if goaway.ErrCode != http2.ErrCodeProtocol {
					return fmt.Errorf("unexpected GOAWAY code %s", goaway.ErrCode)
				}
				return nil
			}
		}
	})
	output := vpp.Vppctl("http client http2 timeout 5 uri http://%s/", listener.Addr())
	AssertNil(<-done)
	AssertContains(output, "failed to connect")
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "connections setup failed HTTP"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway sent PROTOCOL_ERROR"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections established"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections closed"), stats)
}

func Http2ClientCloseBeforeSettingsTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	sessionBaseline := vpp.Vppctl("show session")
	poolCapacity := regexp.MustCompile(`(?m)/\d+\r?$`)
	contextCounts := func() string {
		return poolCapacity.ReplaceAllString(vpp.Vppctl("show http"), "")
	}
	contextBaseline := contextCounts()
	var settings bytes.Buffer
	AssertNil(http2.NewFramer(&settings, nil).WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1}))
	for _, tc := range []struct {
		name        string
		settings    []byte
		established int
		resets      int
		timeouts    int
	}{
		{name: "FIN without SETTINGS"},
		{name: "FIN with truncated SETTINGS", settings: settings.Bytes()[:settings.Len()-1]},
		{name: "reset without SETTINGS", resets: 1},
		{name: "timeout without SETTINGS", timeouts: 1},
		{name: "FIN with complete SETTINGS", settings: settings.Bytes(), established: 1},
	} {
		By(tc.name)
		listener, _ := httpExpectListen(s.HostAddr(), "", false)
		defer listener.Close()
		done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
			preface := make([]byte, len(http2.ClientPreface))
			if _, err := io.ReadFull(conn, preface); err != nil {
				return err
			}
			if string(preface) != http2.ClientPreface {
				return fmt.Errorf("unexpected client preface %q", preface)
			}
			if _, err := http2.NewFramer(nil, conn).ReadFrame(); err != nil {
				return err
			}

			tcp := conn.(*net.TCPConn)
			switch {
			case tc.resets != 0:
				return tcp.SetLinger(0)
			case tc.timeouts != 0:
				// Keep the peer silent until VPP sends FIN on timeout.
				if _, err := io.Copy(io.Discard, tcp); err != nil {
					return err
				}
				return tcp.SetLinger(0)
			}

			// Cork the write so SETTINGS and FIN reach VPP together.
			raw, err := tcp.SyscallConn()
			if err != nil {
				return err
			}
			var sockErr error
			if err := raw.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CORK, 1)
			}); err != nil {
				return err
			}
			if sockErr != nil {
				return sockErr
			}
			if _, err := conn.Write(tc.settings); err != nil {
				return err
			}
			if err := tcp.CloseWrite(); err != nil {
				return err
			}
			_, err = io.Copy(io.Discard, conn)
			return err
		})
		client := "http cli client http2 wait-for-close"
		if tc.timeouts != 0 {
			// The CLI retains the fractional timeout, while HTTP uses whole seconds.
			client = "http client http2 timeout 2.75"
		}
		output := vpp.Vppctl("%s uri http://%s/", client, listener.Addr())
		AssertNil(<-done)
		if tc.established == 0 {
			AssertContains(output, "failed to connect")
		} else {
			AssertContains(output, "transport closed")
		}
		Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
			Should(Equal(sessionBaseline))
		stats := vpp.Vppctl("show http stats version 2")
		AssertEqual(1-tc.established, HttpStatTotal(stats, "connections setup failed HTTP"), stats)
		AssertEqual(tc.established, HttpStatTotal(stats, "connections established"), stats)
		AssertEqual(tc.established, HttpStatTotal(stats, "connections closed"), stats)
		AssertEqual(tc.resets, HttpStatTotal(stats, "connections reset by peer"), stats)
		AssertEqual(tc.timeouts, HttpStatTotal(stats, "connections idle timeout"), stats)
		AssertEqual(0, HttpStatTotal(stats, "connections setup failed transport"), stats)
		AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
		AssertEmpty(vpp.Vppctl("clear http stats"))
	}

	// The next connect reaps postponed half-open contexts. An unroutable
	// destination makes this attempt release its own context synchronously.
	AssertContains(vpp.Vppctl("http cli client http2 uri http://198.51.100.1/no/route"), "failed to connect")
	Eventually(contextCounts, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(contextBaseline), "each worker must release the contexts allocated for the client connections")
}

func Http2TcpGetTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	vpp.Vppctl("http cli server listener add uri http://" + serverAddress)
	Log(vpp.Vppctl("show session verbose 2"))
	args := fmt.Sprintf("--max-time 10 --noproxy '*' --http2-prior-knowledge http://%s/show/version", serverAddress)
	writeOut, log := RunCurlContainer(s.Containers.Curl, args)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(log, "HTTP/2 200")
	AssertContains(writeOut, "<html>", "<html> not found in the result!")
	AssertContains(writeOut, "</html>", "</html> not found in the result!")

	/* test session cleanup */
	httpStreamCleanupDone := false
	tcpSessionCleanupDone := false
	for range 30 {
		o := vpp.Vppctl("show session verbose 2")
		if !strings.Contains(o, "[T] "+serverAddress+"->10.") {
			tcpSessionCleanupDone = true
		}
		if !strings.Contains(o, "[H2]") {
			httpStreamCleanupDone = true
		}
		if httpStreamCleanupDone && tcpSessionCleanupDone {
			break
		}
		time.Sleep(1 * time.Second)
	}
	AssertEqual(true, tcpSessionCleanupDone, "TCP session not cleaned up")
	AssertEqual(true, httpStreamCleanupDone, "HTTP/2 stream not cleaned up")

	/* test server app stop listen */
	vpp.Vppctl("http cli server listener del uri http://" + serverAddress)
	o := vpp.Vppctl("show session verbose proto http")
	AssertNotContains(o, "LISTEN")

	/* test number of active elements in http ctx pool, there should be only 1 (h2 conn scheduler head) */
	o = vpp.Vppctl("show http")
	AssertContains(o, "Thread 0: ctx pool 1/", "not all http ctx pool elemets were released")
}

func Http2TcpPostTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http static server uri tcp://" + serverAddress + " url-handlers max-body-size 20m rx-buff-thresh 20m fifo-size 65k debug 2"))
	Log(vpp.Vppctl("test-url-handler enable"))
	args := fmt.Sprintf("--max-time 10 --noproxy '*' --data-binary @%s --http2-prior-knowledge http://%s/test3", CurlContainerTestFile, serverAddress)
	_, log := RunCurlContainer(s.Containers.Curl, args)
	AssertContains(log, "HTTP/2 200")
}

func Http2MultiplexingTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	vpp.Vppctl("http tps uri http://" + serverAddress + " no-zc")

	args := fmt.Sprintf("--log-file=%s -T10 -n21 -c1 -m100 http://%s/test_file_20M", H2loadLogFileName(s.Containers.H2load), serverAddress)
	s.Containers.H2load.ExtraRunningArgs = args
	s.Containers.H2load.Run()

	defer CollectH2loadLogs(s.Containers.H2load)

	o, _ := s.Containers.H2load.GetOutput()
	Log(o)
	AssertContains(o, " 0 failed")
	AssertContains(o, " 0 errored")
	AssertContains(o, " 0 timeout")
}

func Http2MultiplexingMWTest(s *Http2Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	vpp.Vppctl("http tps uri http://" + serverAddress + " no-zc")

	args := fmt.Sprintf("-T10 -n100 -c4 -r1 -m10 http://%s/test_file_20M", serverAddress)
	s.Containers.H2load.ExtraRunningArgs = args
	s.Containers.H2load.Run()

	o, _ := s.Containers.H2load.GetOutput()
	Log(o)
	AssertContains(o, " 0 failed")
	AssertContains(o, " 0 errored")
	AssertContains(o, " 0 timeout")
}

func Http2TlsTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http static server uri tls://" + serverAddress + " url-handlers debug"))

	args := fmt.Sprintf("--max-time 10 --noproxy '*' -k https://%s/version.json", serverAddress)
	writeOut, log := RunCurlContainer(s.Containers.Curl, args)
	Log(vpp.Vppctl("show session verbose 2"))
	AssertContains(log, "HTTP/2 200")
	AssertContains(log, "ALPN: server accepted h2")
	AssertContains(writeOut, "version")
}

func Htttp2TlsNoAlpnTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http static server uri tls://" + serverAddress + " url-handlers debug"))

	// some magic to do http/2 over TLS without alpn
	tlsConfig := &tls.Config{InsecureSkipVerify: true}
	dialer := &net.Dialer{Timeout: time.Second * 30, DualStack: false}
	conn, err := tls.DialWithDialer(dialer, "tcp", serverAddress, tlsConfig)
	AssertNil(err, fmt.Sprint(err))
	h2Transport := &http2.Transport{DialTLS: func(network, addr string, cfg *tls.Config) (net.Conn, error) { return conn, nil }}
	client := &http.Client{Transport: h2Transport}
	req, err := http.NewRequest("GET", "https://"+serverAddress+"/version.json", nil)
	AssertNil(err, fmt.Sprint(err))
	resp, err := client.Do(req)
	AssertNil(err, fmt.Sprint(err))
	defer resp.Body.Close()
	Log(DumpHttpResp(resp, true))
	AssertHttpStatus(resp, 200)
}

func Http2ContinuationTxTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	vpp.Vppctl("http tps uri http://" + serverAddress + " no-zc")
	args := fmt.Sprintf("-w %%{size_header} --max-time 10 --noproxy '*' --http2-prior-knowledge http://%s/test_file_64?test_header=32k", serverAddress)
	writeOut, log := RunCurlContainer(s.Containers.Curl, args)
	sizeHeader, err := strconv.Atoi(strings.ReplaceAll(writeOut, "\x00", ""))
	// curl container output get rarely corrupted for unknown reason
	if err != nil {
		Log("corrupted output, skipping validation...")
		return
	}
	AssertContains(log, "HTTP/2 200")
	AssertContains(log, "[64 bytes data]")
	AssertGreaterEqual(sizeHeader, 32768)
}

func Http2ServerMemLeakTest(s *Http2Suite) {
	s.SkipUnlessLeakCheck()

	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	vpp.Vppctl("http cli server uri http://" + serverAddress)
	target := fmt.Sprintf("http://%s/show/version", serverAddress)

	/* no goVPP less noise */
	vpp.Disconnect()

	/* warmup requests (FIB, pools) */
	args := fmt.Sprintf("--max-time 10 --noproxy '*' --http2-prior-knowledge -z %s %s %s %s", target, target, target, target)
	_, log := RunCurlContainer(s.Containers.Curl, args)
	AssertContains(log, "HTTP/2 200")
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

func Http2CliTlsTest(s *VethsSuite) {
	uri := "https://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1

	s.Containers.ServerVpp.VppInstance.Vppctl("http cli server uri " + uri)

	o := s.Containers.ClientVpp.VppInstance.Vppctl("http cli client" +
		" uri " + uri + "/show/version")
	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")
	s.Containers.ClientVpp.VppInstance.Vppctl("clear http stats")

	/* second request to test postponed ho-cleanup */
	o = s.Containers.ClientVpp.VppInstance.Vppctl("http cli client" +
		" uri " + uri + "/show/vlib/graph fifo-size 65536")
	Log(o)
	AssertContains(o, "<html>", "<html> not found in the result!")
	AssertContains(o, "</html>", "</html> not found in the result!")

	o = s.Containers.ClientVpp.VppInstance.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections established"))
	AssertEqual(1, HttpStatTotal(o, "requests sent"))
	AssertEqual(1, HttpStatTotal(o, "responses received"))
	AssertEqual(1, HttpStatTotal(o, "application streams opened"))
	AssertEqual(1, HttpStatTotal(o, "application streams closed"))
	o = s.Containers.ServerVpp.VppInstance.Vppctl("show http stats")
	Log(o)
	AssertEqual(2, HttpStatTotal(o, "connections accepted"))
	AssertEqual(2, HttpStatTotal(o, "requests received"))
	AssertEqual(2, HttpStatTotal(o, "responses sent"))
	AssertEqual(2, HttpStatTotal(o, "application streams opened"))
	AssertEqual(2, HttpStatTotal(o, "application streams closed"))
	httpCliMethodsEndToEnd(s.Containers.ClientVpp.VppInstance, uri, "")
}

func http2ClientPostFormTest(s *VethsSuite, usePtr bool) {
	uri := "http://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	o := s.Containers.ServerVpp.VppInstance.Vppctl("http static server uri " + uri + " url-handlers debug")
	Log(o)
	cmd := "http client post http2 verbose uri " + uri + "/interface_stats.json data " + s.Interfaces.Server.VppName()
	if usePtr {
		cmd += " use-ptr"
	}
	o = s.Containers.ClientVpp.VppInstance.Vppctl(cmd)
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
}

func Http2ClientPostFormTest(s *VethsSuite) {
	http2ClientPostFormTest(s, false)
}

func Http2ClientPostFormPtrTest(s *VethsSuite) {
	http2ClientPostFormTest(s, true)
}

func Http2ClientGetTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port2

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	uri := "https://" + serverAddress + "/httpTestFile"
	o := vpp.Vppctl("http client save-to response.txt verbose uri " + uri)
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
	AssertContains(o, "10000000 bytes saved to file")

	logPath := s.Containers.NginxServer.GetHostWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	AssertNil(err)
	AssertContains(string(logContents), "HTTP/2")
	AssertContains(string(logContents), "scheme=https conn=")
}

func Http2ClientH2cTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	uri := "http://" + serverAddress + "/httpTestFile"
	o := vpp.Vppctl("http client http2 save-to response.txt verbose uri " + uri)
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
	AssertContains(o, "10000000 bytes saved to file")

	logPath := s.Containers.NginxServer.GetHostWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	AssertNil(err)
	AssertContains(string(logContents), "HTTP/2")
	AssertContains(string(logContents), "scheme=http conn=")
}

// h2c server answering the first request with the frames from resp, written at once
func http2RawServer(s *Http2Suite, resp func(w *http2.Framer)) (net.Listener, string) {
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1
	l, err := net.Listen("tcp", serverAddress)
	AssertNil(err, fmt.Sprint(err))
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err = io.ReadFull(conn, preface); err != nil {
			return
		}
		framer := http2.NewFramer(conn, conn)
		if err = framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}); err != nil {
			return
		}
		for {
			f, err := framer.ReadFrame()
			if err != nil {
				return
			}
			if _, ok := f.(*http2.HeadersFrame); ok {
				break
			}
		}
		var out bytes.Buffer
		w := http2.NewFramer(&out, nil)
		w.WriteSettingsAck()
		resp(w)
		if _, err = conn.Write(out.Bytes()); err != nil {
			return
		}
		io.Copy(io.Discard, conn)
	}()
	return l, serverAddress
}

func http2HeaderBlock(fields ...hpack.HeaderField) []byte {
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range fields {
		enc.WriteField(f)
	}
	return block.Bytes()
}

func Http2ClientHostHeaderTest(s *Http2Suite) {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), "0"))
	AssertNil(err)
	defer listener.Close()
	hosts := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { hosts <- r.Host })})
	}()

	o := s.Containers.Vpp.VppInstance.Vppctl("http client http2 verbose timeout 5 authority example.com uri http://" +
		listener.Addr().String() + "/")
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
	select {
	case host := <-hosts:
		AssertEqual("example.com", host)
	case <-time.After(time.Second):
		Fail("no request received")
	}
}

func Http2ClientClosedHeadersTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Port1)
	listener, err := net.Listen("tcp", address)
	AssertNil(err)
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer GinkgoRecover()
		defer close(done)
		conn, err := listener.Accept()
		AssertNil(err)
		defer conn.Close()
		AssertNil(conn.SetDeadline(time.Now().Add(10 * time.Second)))
		preface := make([]byte, len(http2.ClientPreface))
		_, err = io.ReadFull(conn, preface)
		AssertNil(err)
		framer := http2.NewFramer(conn, conn)
		AssertNil(framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}))
		readHeaders := func() uint32 {
			for {
				frame, err := framer.ReadFrame()
				AssertNil(err)
				switch frame := frame.(type) {
				case *http2.SettingsFrame:
					if !frame.IsAck() {
						AssertNil(framer.WriteSettingsAck())
					}
				case *http2.HeadersFrame:
					return frame.StreamID
				}
			}
		}
		var block bytes.Buffer
		encoder := hpack.NewEncoder(&block)
		encode := func(fields ...hpack.HeaderField) []byte {
			block.Reset()
			for _, field := range fields {
				AssertNil(encoder.WriteField(field))
			}
			return block.Bytes()
		}
		status := hpack.HeaderField{Name: ":status", Value: "200"}
		length := hpack.HeaderField{Name: "content-length", Value: "1"}
		first := readHeaders()
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: first, BlockFragment: encode(status, length), EndHeaders: true,
		}))
		AssertNil(framer.WriteData(first, true, []byte("x")))
		second := readHeaders()
		// A late, fragmented response for the closed stream adds a dynamic entry.
		// The next response references it, proving the discarded block was decoded.
		late := hpack.HeaderField{Name: "x-late", Value: "retained-in-dynamic-table"}
		fragment := encode(status, late)
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: first, BlockFragment: fragment[:2], EndStream: true,
		}))
		AssertNil(framer.WriteContinuation(first, true, fragment[2:]))
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: second, BlockFragment: encode(status, length, late), EndHeaders: true,
		}))
		AssertNil(framer.WriteData(second, true, []byte("x")))
	}()
	output := vpp.Vppctl("http client http2 repeat 2 timeout 5 uri http://" + address + "/")
	Log(output)
	AssertContains(output, "2 request(s)")
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats"), "connections protocol error"))
	<-done
}

func Http2ClientContinuationH2cTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	block := http2HeaderBlock(hpack.HeaderField{Name: ":status", Value: "200"},
		hpack.HeaderField{Name: "content-length", Value: "5"},
		hpack.HeaderField{Name: "x-test", Value: "continuation"})
	// the continuation reaches the client together with the headers
	l, serverAddress := http2RawServer(s, func(w *http2.Framer) {
		w.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block[:4]})
		w.WriteContinuation(1, true, block[4:])
		w.WriteData(1, true, []byte("hello"))
	})
	defer l.Close()

	o := vpp.Vppctl("http client http2 verbose timeout 5 uri http://" + serverAddress + "/")
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
	AssertContains(o, "x-test: continuation")
}

func Http2ClientNoContentLengthTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	block := http2HeaderBlock(hpack.HeaderField{Name: ":status", Value: "200"},
		hpack.HeaderField{Name: "content-type", Value: "text/plain"})
	l, serverAddress := http2RawServer(s, func(w *http2.Framer) {
		w.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true})
		w.WriteData(1, true, []byte("hello"))
	})
	defer l.Close()

	o := vpp.Vppctl("http client http2 verbose timeout 5 uri http://" + serverAddress + "/")
	AssertContains(o, "hello")
	o = vpp.Vppctl("show http stats")
	Log(o)
	AssertEqual(0, HttpStatTotal(o, "connections protocol error"))
}

// A wire peer honors both flow-control windows, so bodies larger than the VPP
// application FIFO exercise read notifications rather than overflowing it.
type http2RxPeer struct {
	conn          net.Conn
	reader        *bufio.Reader
	framer        *http2.Framer
	window        int64
	initialWindow int64
	streams       map[uint32]int64
	maxFrame      int
}

func newHttp2RxPeer(conn net.Conn) *http2RxPeer {
	reader := bufio.NewReader(conn)
	f := http2.NewFramer(conn, reader)
	f.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	return &http2RxPeer{conn, reader, f, 65535, 65535, make(map[uint32]int64), 16384}
}

func (p *http2RxPeer) control(frame http2.Frame) (bool, error) {
	switch f := frame.(type) {
	case *http2.SettingsFrame:
		if !f.IsAck() {
			err := f.ForeachSetting(func(s http2.Setting) error {
				switch s.ID {
				case http2.SettingInitialWindowSize:
					for id := range p.streams {
						p.streams[id] += int64(s.Val) - p.initialWindow
					}
					p.initialWindow = int64(s.Val)
				case http2.SettingMaxFrameSize:
					p.maxFrame = int(s.Val)
				}
				return nil
			})
			if err != nil {
				return true, err
			}
			return true, p.framer.WriteSettingsAck()
		}
	case *http2.WindowUpdateFrame:
		if f.StreamID == 0 {
			p.window += int64(f.Increment)
		} else {
			if _, ok := p.streams[f.StreamID]; !ok {
				p.streams[f.StreamID] = p.initialWindow
			}
			p.streams[f.StreamID] += int64(f.Increment)
		}
	case *http2.PingFrame:
		if !f.IsAck() {
			return true, p.framer.WritePing(true, f.Data)
		}
	case *http2.GoAwayFrame:
		return true, fmt.Errorf("GOAWAY: %s", f.ErrCode)
	case *http2.RSTStreamFrame:
		return true, fmt.Errorf("RST_STREAM %d: %s", f.StreamID, f.ErrCode)
	default:
		return false, nil
	}
	return true, nil
}

func (p *http2RxPeer) expectReset(id uint32, code http2.ErrCode) error {
	for {
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return err
		}
		if rst, ok := frame.(*http2.RSTStreamFrame); ok {
			if rst.StreamID != id || rst.ErrCode != code {
				return fmt.Errorf("got RST_STREAM %d with %s, want stream %d with %s", rst.StreamID, rst.ErrCode, id, code)
			}
			return nil
		}
		if _, err = p.control(frame); err != nil {
			return err
		}
	}
}

func (p *http2RxPeer) headers(id uint32, fields []hpack.HeaderField, end, fragmented bool) error {
	p.streams[id] = p.initialWindow
	block := http2HeaderBlock(fields...)
	if fragmented {
		if err := p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id,
			BlockFragment: block[:1], EndStream: end}); err != nil {
			return err
		}
		return p.framer.WriteContinuation(id, true, block[1:])
	}
	return p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id,
		BlockFragment: block, EndStream: end, EndHeaders: true})
}

func (p *http2RxPeer) data(id uint32, body []byte, end bool, padding int) error {
	for len(body) > 0 || padding > 0 {
		credit := min(p.window, p.streams[id], int64(p.maxFrame))
		overhead := 0
		if padding > 0 {
			overhead = padding + 1
		}
		if credit < int64(overhead) || credit == 0 {
			frame, err := p.framer.ReadFrame()
			if err != nil {
				return err
			}
			if _, err = p.control(frame); err != nil {
				return err
			}
			continue
		}
		n := min(len(body), int(credit)-overhead)
		var pad []byte
		if padding > 0 {
			pad = make([]byte, padding)
		}
		if err := p.framer.WriteDataPadded(id, end && n == len(body), body[:n], pad); err != nil {
			return err
		}
		p.window -= int64(n + overhead)
		p.streams[id] -= int64(n + overhead)
		body = body[n:]
		if len(body) == 0 {
			return nil
		}
	}
	return p.framer.WriteData(id, end, nil)
}

func (p *http2RxPeer) response(id uint32) ([]byte, string, error) {
	var body []byte
	status := ""
	for {
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return body, status, err
		}
		if handled, err := p.control(frame); handled {
			if err != nil {
				return body, status, err
			}
			continue
		}
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			if f.StreamID != id {
				return body, status, fmt.Errorf("unexpected headers on stream %d", f.StreamID)
			}
			for _, field := range f.Fields {
				if field.Name == ":status" {
					status = field.Value
				}
			}
			if f.StreamEnded() {
				return body, status, nil
			}
		case *http2.DataFrame:
			if f.StreamID != id {
				return body, status, fmt.Errorf("unexpected DATA on stream %d", f.StreamID)
			}
			body = append(body, f.Data()...)
			if f.StreamEnded() {
				return body, status, nil
			}
			if f.Length > 0 {
				if err = p.framer.WriteWindowUpdate(0, f.Length); err != nil {
					return body, status, err
				}
				if err = p.framer.WriteWindowUpdate(id, f.Length); err != nil {
					return body, status, err
				}
			}
		}
	}
}

func http2RxConnect(address string, settings ...http2.Setting) *http2RxPeer {
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	AssertNil(err)
	return http2RxHandshake(conn, settings...)
}

func http2RxHandshake(conn net.Conn, settings ...http2.Setting) *http2RxPeer {
	AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
	_, err := io.WriteString(conn, http2.ClientPreface)
	AssertNil(err)
	p := newHttp2RxPeer(conn)
	settings = append(settings, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100})
	AssertNil(p.framer.WriteSettings(settings...))
	for {
		f, err := p.framer.ReadFrame()
		AssertNil(err)
		_, err = p.control(f)
		AssertNil(err)
		if s, ok := f.(*http2.SettingsFrame); ok && !s.IsAck() {
			return p
		}
	}
}

func http2RxRequest(address, method string, length ...string) []hpack.HeaderField {
	fields := []hpack.HeaderField{{Name: ":method", Value: method}, {Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: address}, {Name: ":path", Value: "/echo"}}
	if len(length) > 0 {
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: length[0]})
	}
	return fields
}

func http2RxServer(s *Http2Suite, send func(*http2RxPeer, uint32) error, settings ...http2.Setting) (net.Listener, string, <-chan error) {
	l, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Port1))
	AssertNil(err)
	AssertNil(l.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
	done := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		preface := make([]byte, len(http2.ClientPreface))
		if _, err = io.ReadFull(conn, preface); err != nil {
			done <- err
			return
		}
		p := newHttp2RxPeer(conn)
		settings = append(settings, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100})
		if err = p.framer.WriteSettings(settings...); err == nil {
			for {
				var f http2.Frame
				f, err = p.framer.ReadFrame()
				if err != nil {
					break
				}
				if h, ok := f.(*http2.MetaHeadersFrame); ok {
					p.streams[h.StreamID] = p.initialWindow
					err = send(p, h.StreamID)
					break
				}
				if _, err = p.control(f); err != nil {
					break
				}
			}
		}
		done <- err
	}()
	return l, l.Addr().String(), done
}

func Http2ClientStreamingBodyTest(s *Http2Suite) {
	for _, tc := range []struct {
		body       string
		emptyEnd   bool
		fragmented bool
		padding    int
	}{
		{"", true, false, 0}, {"hello", false, false, 0}, {"padded", false, true, 15},
		{strings.Repeat("http2-stream!", 12000), true, true, 0},
	} {
		l, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "200"},
				{Name: "content-type", Value: "text/plain"}}, false, tc.fragmented); err != nil {
				return err
			}
			time.Sleep(20 * time.Millisecond)
			if err := p.data(id, []byte(tc.body), !tc.emptyEnd, tc.padding); err != nil {
				return err
			}
			if tc.emptyEnd {
				time.Sleep(20 * time.Millisecond)
				return p.data(id, nil, true, 0)
			}
			return nil
		})
		defer l.Close()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client http2 verbose fifo-size 4k timeout 5 uri http://" + address + "/")
		AssertContains(output, "200 OK")
		if tc.body != "" {
			AssertContains(output, tc.body)
		}
		AssertNil(<-done)
		AssertNil(l.Close())
	}
	AssertEqual(0, HttpStatTotal(s.Containers.Vpp.VppInstance.Vppctl("show http stats"), "connections protocol error"))
}

func Http2ClientTrailersTest(s *Http2Suite) {
	for _, client := range []string{"http cli client", "http client"} {
		for _, body := range []string{"", "trailer-body", strings.Repeat("trailer-body!", 12000)} {
			if client == "http client" && body != "trailer-body" {
				continue
			}
			l, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
				fields := []hpack.HeaderField{{Name: ":status", Value: "200"}}
				if body != "" {
					fields = append(fields, hpack.HeaderField{Name: "content-type", Value: "text/plain"})
				}
				if err := p.headers(id, fields, false, false); err != nil {
					return err
				}
				if err := p.data(id, []byte(body), false, 0); err != nil {
					return err
				}
				block := http2HeaderBlock(hpack.HeaderField{Name: "x-checksum", Value: "discarded-trailer"})
				if err := p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndStream: true,
					BlockFragment: block[:1], PadLength: 7}); err != nil {
					return err
				}
				time.Sleep(25 * time.Millisecond)
				return p.framer.WriteContinuation(id, true, block[1:])
			})
			options := " fifo-size 4"
			if client == "http client" {
				options = " fifo-size 4k verbose timeout 5"
			}
			output := s.Containers.Vpp.VppInstance.Vppctl(client + " http2" + options + " uri http://" + address + "/")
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
			AssertNil(l.Close())
		}
	}
}

func Http2ClientEmptyTrailersRepeatTest(s *Http2Suite) {
	for _, fragmented := range []bool{false, true} {
		By(fmt.Sprintf("empty known-length replies ended by trailers, fragmented=%t", fragmented))
		listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			for request := range 2 {
				if id != uint32(1+2*request) {
					return fmt.Errorf("expected reused connection stream %d, got %d", 1+2*request, id)
				}
				var batch bytes.Buffer
				f := http2.NewFramer(&batch, nil)
				if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true,
					BlockFragment: http2HeaderBlock(hpack.HeaderField{Name: ":status", Value: "200"},
						hpack.HeaderField{Name: "content-length", Value: "0"})}); err != nil {
					return err
				}
				trailers := http2HeaderBlock(hpack.HeaderField{Name: "x-checksum", Value: "empty"})
				block := trailers
				if fragmented {
					block = trailers[:1]
				}
				if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndStream: true,
					EndHeaders: !fragmented, BlockFragment: block}); err != nil {
					return err
				}
				if fragmented {
					if err := f.WriteContinuation(id, true, trailers[1:]); err != nil {
						return err
					}
				}
				if _, err := p.conn.Write(batch.Bytes()); err != nil {
					return err
				}
				if request == 0 {
					for {
						frame, err := p.framer.ReadFrame()
						if err != nil {
							return err
						}
						if h, ok := frame.(*http2.MetaHeadersFrame); ok {
							id = h.StreamID
							break
						}
						if _, err = p.control(frame); err != nil {
							return err
						}
					}
				}
			}
			_, err := io.Copy(io.Discard, p.reader)
			return err
		})
		output := s.Containers.Vpp.VppInstance.Vppctl("http client http2 repeat 2 timeout 5 uri http://%s/", address)
		err := <-done
		listener.Close()
		AssertNil(err)
		AssertContains(output, "2 request(s)")
		AssertNotContains(output, "error")
	}
}

func Http2StreamingInteropTest(s *Http2Suite) {
	http2StreamingInterop(s, "", strings.Repeat("interoperable-stream!", 12000))
}

func http2StreamingInterop(s *Http2Suite, bodies ...string) {
	for _, body := range bodies {
		func() {
			listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), "0"))
			AssertNil(err)
			defer listener.Close()
			handled := make(chan error, 1)
			handler := httpStreamingInteropHandler(2, body, handled)
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						conn.SetDeadline(time.Now().Add(5 * time.Second))
						server := &http2.Server{}
						server.ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
					}()
				}
			}()
			httpStreamingInteropClients(s.Containers.Vpp.VppInstance, 2, listener.Addr().String(), body, handled)
		}()
	}
}

func Http2ClientTrailerAbortTest(s *Http2Suite) {
	for _, client := range []string{"http cli client", "http client"} {
		listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "200"}}, false, false); err != nil {
				return err
			}
			if err := p.data(id, []byte("body-before-trailers"), false, 0); err != nil {
				return err
			}
			block := http2HeaderBlock(hpack.HeaderField{Name: "x-checksum", Value: "unfinished"})
			if err := p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndStream: true,
				BlockFragment: block[:1]}); err != nil {
				return err
			}
			time.Sleep(25 * time.Millisecond)
			return nil // EOF before CONTINUATION must reset the application.
		})
		options := ""
		if client == "http client" {
			options = " timeout 5"
		}
		output := s.Containers.Vpp.VppInstance.Vppctl(client + " http2" + options + " uri http://" + address + "/")
		AssertContains(output, "transport closed")
		AssertNil(<-done)
		AssertNil(listener.Close())
	}
}

func Http2StreamingInteropMWTest(s *Http2Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	http2StreamingInterop(s, strings.Repeat("interoperable-stream!", 12000))
	// Retain the empty exchange before the large upload so SETTINGS are negotiated.
	http2ServerStreamingInterop(s)
}

func Http2ServerStreamingInteropTest(s *Http2Suite) {
	http2ServerStreamingInterop(s)
}

func http2ServerStreamingInterop(s *Http2Suite, bodies ...string) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	transport := &http2.Transport{AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, address string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	httpServerStreamingInterop(client, 2, "http://"+address, bodies...)
	AssertEqual(1, HttpStatTotal(s.Containers.Vpp.VppInstance.Vppctl("show http stats"), "connections accepted"))
}

func Http2StreamingExchangeMWTest(s *Http2Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	http2StreamingTxExchange(s, []string{"/echo-stream-drain", "/echo-stream-close"},
		[]string{strings.Repeat("both-directions!", 10000)})
}

func Http2StreamingMultiplexingMWTest(s *Http2Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	Http2ServerStreamingMultiplexingTest(s)
}

func Http2ServerTrailersTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	writeHeaders := func(id uint32, fields []hpack.HeaderField, end bool) {
		block.Reset()
		for _, field := range fields {
			AssertNil(encoder.WriteField(field))
		}
		AssertNil(p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndStream: end,
			EndHeaders: true, BlockFragment: block.Bytes()}))
	}
	for i, body := range []string{"", "small-body", strings.Repeat("body-before-trailers!", 10000)} {
		id := uint32(2*i + 1)
		fields := append(http2RxRequest(address, "POST"), hpack.HeaderField{Name: "x-checksum", Value: "table-entry"})
		writeHeaders(id, fields, false)
		p.streams[id] = p.initialWindow
		AssertNil(p.data(id, []byte(body), false, 0))
		// Reuses dynamic entries from the initial headers and previous streams.
		var trailers []hpack.HeaderField
		if i != 0 {
			trailers = []hpack.HeaderField{{Name: "x-checksum", Value: "table-entry"}}
		}
		writeHeaders(id, trailers, true)
		reply, status, err := p.response(id)
		AssertNil(err)
		AssertEqual("200", status)
		AssertEqual(body, string(reply))
	}
}

func Http2TrailerErrorsTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	for _, tc := range []struct {
		name           string
		end            bool
		badCompression bool
		length         string
	}{
		{"pseudo-header", true, false, ""}, {"missing END_STREAM", false, false, ""},
		{"short body", true, false, "11"}, {"compression", true, true, ""},
	} {
		By(tc.name)
		p := http2RxConnect(address)
		fields := http2RxRequest(address, "POST")
		if tc.length != "" {
			fields = append(fields, hpack.HeaderField{Name: "content-length", Value: tc.length})
		}
		AssertNil(p.headers(1, fields, false, false))
		AssertNil(p.data(1, []byte("unfinished"), false, 0))
		// Literal with indexing inserts x-sync after the invalid pseudo-header.
		block := []byte{0x88, 0x40, 6, 'x', '-', 's', 'y', 'n', 'c', 2, 'o', 'k'}
		if !tc.end || tc.length != "" {
			block = block[1:]
		}
		if tc.badCompression {
			block = append(block, 0x80)
		}
		AssertNil(p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: tc.end,
			EndHeaders: false, BlockFragment: block[:1]}))
		AssertNil(p.framer.WriteContinuation(1, true, block[1:]))
		for {
			frame, err := p.framer.ReadFrame()
			AssertNil(err)
			if tc.badCompression {
				if f, ok := frame.(*http2.GoAwayFrame); ok {
					AssertEqual(http2.ErrCodeCompression, f.ErrCode)
					break
				}
			} else if f, ok := frame.(*http2.RSTStreamFrame); ok {
				AssertEqual(uint32(1), f.StreamID)
				AssertEqual(http2.ErrCodeProtocol, f.ErrCode)
				break
			}
			_, err = p.control(frame)
			AssertNil(err)
		}
		if !tc.badCompression {
			// Static-only request fields followed by the dynamic trailer entry.
			block = []byte{0x83, 0x86, 0x04, 5, '/', 'e', 'c', 'h', 'o',
				0x01, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0xbe}
			AssertNil(p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndStream: true,
				EndHeaders: true, BlockFragment: block}))
			_, status, err := p.response(3)
			AssertNil(err)
			AssertEqual("200", status)
		}
		AssertNil(p.conn.Close())
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(3, HttpStatTotal(stats, "streams protocol error"), stats)
	AssertEqual(3, HttpStatTotal(stats, "streams reset by protocol"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "header limit rejections"), stats)
}

func Http2RefusedHeadersTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	for _, tc := range []struct {
		name       string
		fragmented bool
		large      bool
	}{
		{"single HEADERS", false, false},
		{"HEADERS and CONTINUATION", true, false},
		{"header list over the decoded size limit", true, true},
	} {
		By(tc.name)
		AssertEmpty(vpp.Vppctl("clear http stats"))
		conn, err := net.DialTimeout("tcp", address, 5*time.Second)
		AssertNil(err)
		DeferCleanup(func() { conn.Close() })
		AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		p := newHttp2RxPeer(conn)
		var block, wire bytes.Buffer
		encoder := hpack.NewEncoder(&block)
		writeRequest := func() {
			block.Reset()
			for _, field := range http2RxRequest(address, "POST") {
				AssertNil(encoder.WriteField(field))
			}
		}
		field := hpack.HeaderField{Name: "x-sync", Value: "inserted-on-refused-stream"}

		// Pipeline both requests before reading the server's SETTINGS.
		wire.WriteString(http2.ClientPreface)
		writer := http2.NewFramer(&wire, nil)
		AssertNil(writer.WriteSettings())
		writeRequest()
		AssertNil(writer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: block.Bytes()}))
		writeRequest()
		if tc.large {
			// Huffman encoding keeps this block within the reassembly limit.
			AssertNil(encoder.WriteField(hpack.HeaderField{Name: "x-large", Value: strings.Repeat("a", 3000)}))
		}
		split := block.Len()
		AssertNil(encoder.WriteField(field))
		if tc.fragmented {
			AssertNil(writer.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndStream: true, BlockFragment: block.Bytes()[:split]}))
			AssertNil(writer.WriteContinuation(3, true, block.Bytes()[split:]))
		} else {
			AssertNil(writer.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndStream: true, EndHeaders: true, BlockFragment: block.Bytes()}))
		}
		_, err = conn.Write(wire.Bytes())
		AssertNil(err)

		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		settings, ok := frame.(*http2.SettingsFrame)
		AssertEqual(true, ok, fmt.Sprintf("expected SETTINGS, got %T", frame))
		limit, _ := settings.Value(http2.SettingMaxConcurrentStreams)
		AssertEqual(uint32(1), limit)
		_, err = p.control(settings)
		AssertNil(err)
		for {
			frame, err := p.framer.ReadFrame()
			AssertNil(err)
			if reset, ok := frame.(*http2.RSTStreamFrame); ok {
				AssertEqual(uint32(3), reset.StreamID)
				AssertEqual(http2.ErrCodeRefusedStream, reset.ErrCode)
				break
			}
			_, err = p.control(frame)
			AssertNil(err)
		}
		sessions := vpp.Vppctl("show session verbose 2")
		AssertContains(sessions, "streams: 1 allocated, local limit 1")
		AssertContains(sessions, "req state: transport io more streaming data")

		// Finishing stream 1 frees a slot. Stream 5 references the HPACK entry
		// inserted by stream 3, including when it was sent in CONTINUATION.
		AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		body := []byte("active stream")
		AssertNil(p.framer.WriteData(1, true, body))
		reply, status, err := p.response(1)
		AssertNil(err)
		AssertEqual("200", status)
		AssertEqual(string(body), string(reply))

		AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		writeRequest()
		offset := block.Len()
		AssertNil(encoder.WriteField(field))
		AssertEqual([]byte{0xbe}, block.Bytes()[offset:], "expected an indexed reference to the newest dynamic entry")
		AssertNil(p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 5, EndStream: true, EndHeaders: true, BlockFragment: block.Bytes()}))
		_, status, err = p.response(5)
		AssertNil(err)
		AssertEqual("200", status)
		stats := vpp.Vppctl("show http stats version 2")
		AssertEqual(2, HttpStatTotal(stats, "application streams opened"), stats)
		AssertEqual(1, HttpStatTotal(stats, "peer streams refused"), stats)
		AssertEqual(1, HttpStatTotal(stats, "rst stream frames sent"), stats)
		AssertEqual(1, HttpStatTotal(stats, "rst stream sent REFUSED_STREAM"), stats)
		AssertEqual(0, HttpStatTotal(stats, "streams reset by protocol"), stats)
		AssertEqual(0, HttpStatTotal(stats, "stream opens blocked by peer limit"), stats)
		AssertNotContains(stats, "control streams opened")
		AssertEqual(1, HttpStatTotal(vpp.Vppctl("show http stats"), "peer streams refused"))
		AssertNil(conn.Close())
	}
}

func Http2ContinuationTooLargeTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	// 4 KB fifos limit the header list to 2 KB
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()
	AssertNil(p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true,
		BlockFragment: http2HeaderBlock(http2RxRequest(address, "GET")...)}))
	// Cross the buffer limit with END_HEADERS unset and require an immediate GOAWAY.
	filler := make([]byte, 1500)
	AssertNil(p.framer.WriteContinuation(1, false, filler))
	AssertNil(p.framer.WriteContinuation(1, false, filler))
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err, "expected GOAWAY before END_HEADERS")
		if f, ok := frame.(*http2.GoAwayFrame); ok {
			AssertEqual(http2.ErrCodeCompression, f.ErrCode)
			break
		}
		_, err = p.control(frame)
		AssertNil(err)
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway sent COMPRESSION_ERROR"), stats)
	AssertEqual(0, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(0, HttpStatTotal(stats, "responses sent"), stats)

	By("rejecting a fragmented block that exceeds the decoded limit")
	decoded := http2RxConnect(address)
	defer decoded.conn.Close()
	fields := append(http2RxRequest(address, "GET"), hpack.HeaderField{Name: "x-large", Value: strings.Repeat("a", 2500)})
	AssertNil(decoded.headers(1, fields, true, true))
	_, status, err := decoded.response(1)
	AssertNil(err)
	AssertEqual("431", status)

	stats = vpp.Vppctl("show http stats version 2")
	AssertEqual(2, HttpStatTotal(stats, "header limit rejections"), stats)
	AssertEqual(0, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "responses sent"), stats)
	AssertEqual(1, HttpStatTotal(stats, "responses sent 4xx"), stats)
}

func Http2GoAwayDrainPeerFinTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers keepalive-timeout 2", address))
	baseline := vpp.Vppctl("show session")

	p := http2RxConnect(address)
	defer p.conn.Close()
	AssertNil(p.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	AssertNil(p.headers(1, []hpack.HeaderField{
		{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: address}, {Name: ":path", Value: "/interface_stats.json"},
		{Name: "content-length", Value: "4"},
	}, false, false))
	// A DATA header declaring 16 KiB plus one byte is rejected while still buffered.
	_, err := p.conn.Write([]byte{0, 0x40, 1, byte(http2.FrameData), 0, 0, 0, 0, 1})
	AssertNil(err)
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if goaway, ok := frame.(*http2.GoAwayFrame); ok {
			AssertEqual(http2.ErrCodeFrameSize, goaway.ErrCode)
			break
		}
		_, err = p.control(frame)
		AssertNil(err)
	}
	_, err = p.framer.ReadFrame()
	AssertEqual(io.EOF, err)
	AssertNil(p.conn.(*net.TCPConn).CloseWrite())
	Eventually(func() string {
		return vpp.Vppctl("show session tcp %s->%s", address, p.conn.LocalAddr())
	}, defaultHttpTimeout, 100*time.Millisecond).Should(ContainSubstring("TIME_WAIT"))

	// TIME_WAIT outlasts the drain deadline and keeps the HTTP context allocated.
	Eventually(func() string {
		return vpp.Vppctl("show session")
	}, defaultHttpTimeout, 100*time.Millisecond).Should(Equal(baseline))
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway frames sent"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway sent FRAME_SIZE_ERROR"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections timeout"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections accepted"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections closed"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections transport closed"), stats)

	By("closing a healthy connection from the peer")
	peer := http2RxConnect(address)
	defer peer.conn.Close()
	fields := http2RxRequest(address, "GET")
	fields[3].Value = "/version.json"
	AssertNil(peer.headers(1, fields, true, false))
	_, status, err := peer.response(1)
	AssertNil(err)
	AssertEqual("200", status)
	AssertNil(peer.conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	AssertNil(peer.conn.(*net.TCPConn).CloseWrite())
	_, err = io.Copy(io.Discard, peer.conn)
	AssertNil(err)
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(baseline))
	stats = vpp.Vppctl("show http stats version 2")
	AssertEqual(2, HttpStatTotal(stats, "connections closed"), stats)
	AssertEqual(1, HttpStatTotal(stats, "connections transport closed"), stats)
	AssertEqual(0, HttpStatTotal(stats, "connections reset by peer"), stats)
}

func Http2GoAwayReceivedTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()

	AssertNil(p.framer.WriteGoAway(0, http2.ErrCodeNo, nil))
	// A PING ACK proves the preceding GOAWAY has been processed.
	AssertNil(p.framer.WritePing(false, [8]byte{1}))
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if ping, ok := frame.(*http2.PingFrame); ok && ping.IsAck() {
			AssertEqual([8]byte{1}, ping.Data)
			break
		}
		_, err = p.control(frame)
		AssertNil(err)
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "goaway frames received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway received NO_ERROR"), stats)
	AssertNotContains(stats, "goaway received PROTOCOL_ERROR")

	AssertNil(p.framer.WriteGoAway(0, http2.ErrCodeProtocol, nil))
	_, err := p.framer.ReadFrame()
	AssertEqual(io.EOF, err)
	stats = vpp.Vppctl("show http stats version 2")
	AssertEqual(2, HttpStatTotal(stats, "goaway frames received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway received PROTOCOL_ERROR"), stats)
	AssertEqual(0, HttpStatTotal(stats, "goaway frames sent"), stats)

	unknown := http2RxConnect(address)
	defer unknown.conn.Close()
	// A peer can send a value used internally by VPP. On the wire it is unknown.
	AssertNil(unknown.framer.WriteGoAway(0, http2.ErrCode(0xfffffffe), nil))
	for {
		frame, err := unknown.framer.ReadFrame()
		if err != nil {
			AssertEqual(io.EOF, err)
			break
		}
		handled, err := unknown.control(frame)
		AssertNil(err)
		AssertEqual(true, handled, fmt.Sprintf("unexpected frame before EOF %T", frame))
	}
	stats = vpp.Vppctl("show http stats version 2")
	AssertEqual(3, HttpStatTotal(stats, "goaway frames received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway received UNKNOWN"), stats)
	stats = vpp.Vppctl("show http stats")
	AssertEqual(3, HttpStatTotal(stats, "goaway frames received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "goaway received UNKNOWN"), stats)

	var workers uint64
	for thread := range s.CpusPerVppContainer {
		stats := vpp.Vppctl("show http stats version 2 thread %d", thread)
		values := StatTableValues(stats, "goaway received UNKNOWN")
		AssertEqual(2, len(values), stats)
		AssertEqual(uint64(1), values[0], stats)
		workers += values[1]
	}
	AssertEqual(uint64(1), workers)
	AssertNotContains(vpp.Vppctl("show http stats version 1"), "goaway frames received")
	AssertNotContains(vpp.Vppctl("show http stats version 3"), "goaway received UNKNOWN")
	AssertEmpty(vpp.Vppctl("clear http stats"))
	stats = vpp.Vppctl("show http stats version 2")
	AssertEqual(0, HttpStatTotal(stats, "goaway frames received"), stats)
	AssertNotContains(stats, "goaway received UNKNOWN")
}

func Http2PeerStreamLimitTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	listener, _ := httpExpectListen(s.HostAddr(), "", false)
	defer listener.Close()
	release := make(chan struct{})
	done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			return err
		}
		framer := http2.NewFramer(conn, conn)
		if err := framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1}); err != nil {
			return err
		}
		<-release
		return nil
	})
	output := vpp.Vppctl("http client http2 streams 2 repeat 2 timeout 5 uri http://%s/", listener.Addr())
	close(release)
	AssertNil(<-done)
	AssertContains(output, "max streams hit")
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "stream opens blocked by peer limit"), stats)
	AssertEqual(0, HttpStatTotal(stats, "peer streams refused"), stats)
	workers := uint64(0)
	for thread := range s.CpusPerVppContainer {
		stats := vpp.Vppctl("show http stats version 2 thread %d", thread)
		values := StatTableValues(stats, "stream opens blocked by peer limit")
		AssertEqual(2, len(values), stats)
		AssertEqual(uint64(1), values[0], stats)
		workers += values[1]
	}
	AssertEqual(uint64(1), workers)
}

// Wait for the peer's SETTINGS and its ACK while withholding our ACK.
func http2RxConnectWithoutAck(address string) *http2RxPeer {
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	AssertNil(err)
	DeferCleanup(conn.Close)
	AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
	_, err = io.WriteString(conn, http2.ClientPreface)
	AssertNil(err)
	p := newHttp2RxPeer(conn)
	AssertNil(p.framer.WriteSettings())

	frame, err := p.framer.ReadFrame()
	AssertNil(err)
	settings, ok := frame.(*http2.SettingsFrame)
	AssertEqual(true, ok, fmt.Sprintf("expected server SETTINGS, got %T", frame))
	AssertEqual(false, settings.IsAck())
	window, ok := settings.Value(http2.SettingInitialWindowSize)
	AssertEqual(true, ok)
	p.initialWindow = int64(window)

	frame, err = p.framer.ReadFrame()
	AssertNil(err)
	settings, ok = frame.(*http2.SettingsFrame)
	AssertEqual(true, ok, fmt.Sprintf("expected server SETTINGS ACK, got %T", frame))
	AssertEqual(true, settings.IsAck())
	return p
}

func (p *http2RxPeer) expectNextPingAck(data [8]byte, phase string) {
	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	AssertNil(p.framer.WritePing(false, data))
	frame, err := p.framer.ReadFrame()
	AssertNil(err)
	ping, ok := frame.(*http2.PingFrame)
	AssertEqual(true, ok, fmt.Sprintf("expected PING ACK %s, got %T", phase, frame))
	AssertEqual(true, ping.IsAck())
	AssertEqual(data, ping.Data)
}

func Http2InitialSettingsWindowTest(s *Http2Suite) {
	const fifoSize = 4 * 1024
	const connWindowSize = 10 << 20
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnectWithoutAck(address)
	AssertEqual(true, p.initialWindow > 0 && p.initialWindow < fifoSize)

	// Consuming request metadata can restore stream credit up to the FIFO size.
	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	oversized := make([]byte, fifoSize+1)
	AssertNil(p.headers(1, http2RxRequest(address, "POST", strconv.Itoa(len(oversized)+1)), false, false))
	AssertNil(p.framer.WriteData(1, false, oversized))
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if update, ok := frame.(*http2.WindowUpdateFrame); ok {
			AssertEqual(uint32(1), update.StreamID, "only stream credit may increase before SETTINGS ACK")
			continue
		}
		reset, ok := frame.(*http2.RSTStreamFrame)
		AssertEqual(true, ok, fmt.Sprintf("expected stream reset before SETTINGS ACK, got %T", frame))
		AssertEqual(uint32(1), reset.StreamID)
		AssertEqual(http2.ErrCodeFlowControl, reset.ErrCode)
		break
	}

	// The PING ACK follows processing of DATA on the already reset stream.
	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	discarded := make([]byte, 123)
	pingData := [8]byte{1, 2, 3, 4}
	AssertNil(p.framer.WriteData(1, false, discarded))
	AssertNil(p.framer.WritePing(false, pingData))
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if ping, ok := frame.(*http2.PingFrame); ok {
			AssertEqual(true, ping.IsAck())
			AssertEqual(pingData, ping.Data)
			break
		}
		reset, ok := frame.(*http2.RSTStreamFrame)
		AssertEqual(true, ok, fmt.Sprintf("unexpected frame before SETTINGS ACK: %T", frame))
		AssertEqual(uint32(1), reset.StreamID)
		AssertEqual(http2.ErrCodeStreamClosed, reset.ErrCode)
	}

	// The first PING ACK can precede a connection update queued at the end of
	// the same receive batch. Check again while withholding SETTINGS ACK.
	pingData[0]++
	p.expectNextPingAck(pingData, "before SETTINGS ACK")

	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	AssertNil(p.framer.WriteSettingsAck())
	frame, err := p.framer.ReadFrame()
	AssertNil(err)
	update, ok := frame.(*http2.WindowUpdateFrame)
	AssertEqual(true, ok, fmt.Sprintf("expected connection WINDOW_UPDATE, got %T", frame))
	AssertEqual(uint32(0), update.StreamID)
	p.window -= int64(len(oversized) + len(discarded))
	AssertEqual(uint32(connWindowSize-p.window), update.Increment)
	_, err = p.control(update)
	AssertNil(err)

	// Discarded DATA must also trigger replenishment after SETTINGS ACK.
	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	consumed := connWindowSize/2 + 1
	payload := make([]byte, p.maxFrame)
	for left := consumed; left > 0; {
		n := min(left, len(payload))
		AssertNil(p.framer.WriteData(1, false, payload[:n]))
		left -= n
	}
	p.window -= int64(consumed)
	pingData[0]++
	AssertNil(p.framer.WritePing(false, pingData))
	for gotUpdate, gotPing := false, false; !gotUpdate || !gotPing; {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		switch f := frame.(type) {
		case *http2.WindowUpdateFrame:
			AssertEqual(false, gotUpdate, "duplicate connection WINDOW_UPDATE")
			AssertEqual(uint32(0), f.StreamID)
			AssertEqual(uint32(consumed), f.Increment)
			_, err = p.control(f)
			AssertNil(err)
			gotUpdate = true
		case *http2.PingFrame:
			AssertEqual(true, f.IsAck())
			AssertEqual(pingData, f.Data)
			gotPing = true
		case *http2.RSTStreamFrame:
			AssertEqual(uint32(1), f.StreamID)
			AssertEqual(http2.ErrCodeStreamClosed, f.ErrCode)
		default:
			AssertNil(fmt.Errorf("unexpected frame during connection replenishment: %T", frame))
		}
	}

	// A duplicate queued after the expected update must precede this PING ACK.
	pingData[0]++
	p.expectNextPingAck(pingData, "after connection replenishment")

	// The upload spans multiple stream windows with the same 4 KiB FIFO.
	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	body := strings.Repeat("small fifo upload", 500)
	AssertNil(p.headers(3, http2RxRequest(address, "POST"), false, true))
	AssertNil(p.data(3, []byte(body), true, 0))
	reply, status, err := p.response(3)
	AssertNil(err)
	AssertEqual("200", status)
	AssertEqual(body, string(reply))
}

func Http2ClientStreamingAbortTest(s *Http2Suite) {
	for _, reset := range []bool{false, true} {
		l, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "200"}}, false, false); err != nil {
				return err
			}
			if err := p.data(id, []byte("incomplete-body"), false, 0); err != nil {
				return err
			}
			time.Sleep(20 * time.Millisecond)
			if reset {
				return p.framer.WriteRSTStream(id, http2.ErrCodeCancel)
			}
			return nil // TCP EOF is not message EOF.
		})
		defer l.Close()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client http2 verbose timeout 5 uri http://" + address + "/")
		AssertContains(output, "transport closed")
		AssertNil(<-done)
		AssertNil(l.Close())
	}
}

func Http2ClientStreamingFinalResetTest(s *Http2Suite) {
	l, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
		if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "200"},
			{Name: "content-type", Value: "text/plain"}}, false, false); err != nil {
			return err
		}
		var batch bytes.Buffer
		f := http2.NewFramer(&batch, nil)
		if err := f.WriteData(id, true, []byte("complete-before-reset")); err != nil {
			return err
		}
		if err := f.WriteRSTStream(id, http2.ErrCodeNo); err != nil {
			return err
		}
		_, err := p.conn.Write(batch.Bytes())
		return err
	})
	defer l.Close()
	output := s.Containers.Vpp.VppInstance.Vppctl("http client http2 verbose timeout 5 uri http://" + address + "/")
	AssertContains(output, "complete-before-reset")
	AssertNil(<-done)
}

func Http2ClientKnownLengthFinalResetTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	file := "/tmp/http2-reset-upload.txt"
	AssertNil(vpp.Container.CreateFile(file, strings.Repeat("upload", 10000)))
	var responseBytes, responseBodies int
	for _, tc := range []struct{ status, body string }{
		{"411", ""}, {"411", "request-rejected"}, {"200", "request-complete"},
	} {
		body := tc.body
		listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			// Send the complete reply and the reset in one write.
			var batch bytes.Buffer
			f := http2.NewFramer(&batch, nil)
			if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true, EndStream: body == "",
				BlockFragment: http2HeaderBlock(hpack.HeaderField{Name: ":status", Value: tc.status},
					hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))})}); err != nil {
				return err
			}
			if body != "" {
				if err := f.WriteData(id, true, []byte(body)); err != nil {
					return err
				}
			}
			if err := f.WriteRSTStream(id, http2.ErrCodeNo); err != nil {
				return err
			}
			if _, err := p.conn.Write(batch.Bytes()); err != nil {
				return err
			}
			if err := p.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				return err
			}
			if _, err := io.Copy(io.Discard, p.reader); err != nil {
				return fmt.Errorf("waiting for VPP to close after RST_STREAM(NO_ERROR): %w", err)
			}
			return nil
		}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		output := vpp.Vppctl("http cli client http2 stream method put fifo-size 4 wait-for-peer-close file %s uri http://%s/",
			file, address)
		err := <-done
		listener.Close()
		AssertNil(err)
		if body == "" {
			AssertContains(output, "response code: 411")
		} else {
			AssertEqual(body, strings.TrimSpace(output))
			responseBytes += len(body)
			responseBodies++
		}
		AssertNotContains(output, "transport closed")
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(0, HttpStatTotal(stats, "request body bytes sent"), stats)
	AssertEqual(0, HttpStatTotal(stats, "completed request bodies sent"), stats)
	AssertEqual(3, HttpStatTotal(stats, "aborted request bodies sent"), stats)
	AssertEqual(responseBytes, HttpStatTotal(stats, "response body bytes received"), stats)
	AssertEqual(responseBodies, HttpStatTotal(stats, "completed response bodies received"), stats)
	AssertEqual(0, HttpStatTotal(stats, "aborted response bodies received"), stats)
}

func Http2ClientStreamingBodylessTest(s *Http2Suite) {
	for _, tc := range []struct {
		status  string
		length  string
		interim bool
	}{{"204", "", false}, {"304", "123", false}, {"200", "0", false}, {"200", "", true}} {
		l, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			if tc.interim {
				if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "100"}}, false, false); err != nil {
					return err
				}
			}
			fields := []hpack.HeaderField{{Name: ":status", Value: tc.status}, {Name: "content-type", Value: "text/plain"}}
			if tc.length != "" {
				fields = append(fields, hpack.HeaderField{Name: "content-length", Value: tc.length})
			}
			if err := p.headers(id, fields, !tc.interim, true); err != nil {
				return err
			}
			if tc.interim {
				return p.data(id, []byte("final-response-body"), true, 0)
			}
			return nil
		})
		defer l.Close()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client http2 verbose timeout 5 uri http://" + address + "/")
		AssertContains(output, tc.status)
		AssertNotContains(output, "transport closed")
		if tc.interim {
			AssertContains(output, "final-response-body")
		}
		AssertNil(<-done)
		AssertNil(l.Close())
	}
}

func Http2ServerStreamingBodyTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	for _, method := range []string{"GET", "POST", "PUT"} {
		for _, body := range []string{"", "small-body", strings.Repeat("streamed-request!", 10000)} {
			p := http2RxConnect(address)
			AssertNil(p.headers(1, http2RxRequest(address, method), false, true))
			endWithData := body == "small-body"
			AssertNil(p.data(1, []byte(body), endWithData, 0))
			if !endWithData {
				AssertNil(p.data(1, nil, true, 0))
			}
			reply, status, err := p.response(1)
			AssertNil(err)
			AssertEqual("200", status)
			AssertEqual(body, string(reply))
			AssertNil(p.conn.Close())
		}
	}
}

func Http2ServerStreamingPaddingTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()
	AssertNil(p.headers(1, http2RxRequest(address, "POST"), false, false))
	// Consume several complete stream windows without delivering any body bytes.
	for range 40 {
		AssertNil(p.data(1, nil, false, 255))
	}
	AssertNil(p.data(1, []byte("body-without-padding"), true, 31))
	body, status, err := p.response(1)
	AssertNil(err)
	AssertEqual("200", status)
	AssertEqual("body-without-padding", string(body))
	const payloadStat = "request body bytes received"
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(len(body), HttpStatTotal(stats, payloadStat), stats)
	AssertEqual(1, HttpStatTotal(stats, "completed request bodies received"), stats)
	AssertEqual(0, HttpStatTotal(stats, "aborted request bodies received"), stats)
	AssertEqual(len(body), HttpStatTotal(vpp.Vppctl("show http stats"), payloadStat))
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats version 1"), payloadStat))
	var workerBytes uint64
	for thread := 0; thread <= vpp.CpuConfig.NumWorkers; thread++ {
		stats := vpp.Vppctl("show http stats version 2 thread %d", thread)
		counts := StatTableValues(stats, payloadStat)
		AssertEqual(2, len(counts), stats)
		AssertEqual(uint64(len(body)), counts[0], stats)
		workerBytes += counts[1]
	}
	AssertEqual(uint64(len(body)), workerBytes)
}

func Http2ServerStreamingMultiplexingTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()
	AssertNil(p.headers(1, http2RxRequest(address, "POST"), false, false))
	AssertNil(p.data(1, []byte("waiting-for-end"), false, 0))
	AssertNil(p.headers(3, http2RxRequest(address, "GET"), true, true))
	body, status, err := p.response(3)
	AssertNil(err)
	AssertEqual("200", status)
	AssertEmpty(body)
	AssertNil(p.data(1, nil, true, 0))
	body, status, err = p.response(1)
	AssertNil(err)
	AssertEqual("200", status)
	AssertEqual("waiting-for-end", string(body))
	AssertNil(p.headers(5, http2RxRequest(address, "POST"), false, false))
	AssertNil(p.data(5, []byte("cancelled-request"), false, 0))
	AssertNil(p.framer.WriteRSTStream(5, http2.ErrCodeCancel))
	AssertNil(p.headers(7, http2RxRequest(address, "GET"), true, false))
	body, status, err = p.response(7)
	AssertNil(err)
	AssertEqual("200", status)
	AssertEmpty(body)
}

func Http2ServerStreamingLengthTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	for _, tc := range []struct {
		length   string
		body     string
		endHead  bool
		endBody  bool
		protocol string
	}{
		{length: "0", body: "x"},
		{length: "5", endHead: true},
		{length: "5", body: "abcd", endBody: true},
		{length: "0", body: "x", protocol: "connect-udp"},
		{length: "0", body: "x", protocol: "websocket"},
	} {
		p := http2RxConnect(address)
		fields := http2RxRequest(address, "POST")
		if tc.protocol != "" {
			fields = http2RxRequest(address, "CONNECT")
			fields = append(fields, hpack.HeaderField{Name: ":protocol", Value: tc.protocol})
		}
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: tc.length})
		// Batch frames so an early application response cannot mask a length error.
		var batch bytes.Buffer
		f := http2.NewFramer(&batch, nil)
		AssertNil(f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: tc.endHead,
			BlockFragment: http2HeaderBlock(fields...)}))
		if !tc.endHead {
			AssertNil(f.WriteData(1, false, []byte(tc.body)))
		}
		if tc.endBody {
			AssertNil(f.WriteData(1, true, nil))
		}
		_, err := p.conn.Write(batch.Bytes())
		AssertNil(err)
		AssertNil(p.expectReset(1, http2.ErrCodeProtocol))
		AssertNil(p.headers(3, http2RxRequest(address, "GET"), true, false))
		_, status, err := p.response(3)
		AssertNil(err)
		AssertEqual("200", status)
		AssertNil(p.conn.Close())
	}
}

func Http2ServerStreamingRejectedTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http static server uri http://" + address + " url-handlers"))
	p := http2RxConnect(address)
	defer p.conn.Close()
	AssertNil(p.headers(1, http2RxRequest(address, "POST"), false, false))
	_, status, err := p.response(1)
	AssertNil(err)
	AssertEqual("411", status)
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if rst, ok := frame.(*http2.RSTStreamFrame); ok {
			AssertEqual(uint32(1), rst.StreamID)
			AssertEqual(http2.ErrCodeNo, rst.ErrCode)
			break
		}
		_, err = p.control(frame)
		AssertNil(err)
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "rst stream sent NO_ERROR"), stats)
	AssertNil(p.headers(3, http2RxRequest(address, "GET"), true, false))
	_, status, err = p.response(3)
	AssertNil(err)
	AssertEqual("404", status)
}

func http2TxHeaders(h *http2.MetaHeadersFrame) error {
	if h.StreamEnded() {
		return fmt.Errorf("streaming HEADERS ended stream %d", h.StreamID)
	}
	for _, field := range h.Fields {
		if field.Name == "content-length" || field.Name == "transfer-encoding" {
			return fmt.Errorf("streaming HEADERS contain %s", field.Name)
		}
	}
	return nil
}

func http2TxReadBody(p *http2RxPeer, id uint32, window uint32, replenish bool) ([]byte, bool, error) {
	return http2TxReadBodyWithStart(p, id, window, replenish, nil)
}

func http2TxReadBodyWithStart(p *http2RxPeer, id uint32, window uint32, replenish bool, onFirstData func() error) ([]byte, bool, error) {
	var body []byte
	streamCredit, connectionCredit := int64(window), int64(65535)
	for {
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return body, false, err
		}
		if handled, err := p.control(frame); handled {
			if err != nil {
				return body, false, err
			}
			continue
		}
		f, ok := frame.(*http2.DataFrame)
		if !ok || f.StreamID != id {
			return body, false, fmt.Errorf("expected DATA on stream %d, got %v", id, frame)
		}
		streamCredit -= int64(f.Length)
		connectionCredit -= int64(f.Length)
		if streamCredit < 0 || connectionCredit < 0 {
			return body, false, fmt.Errorf("DATA exceeded peer flow-control credit")
		}
		data := f.Data()
		if onFirstData != nil && len(data) > 0 {
			if err := onFirstData(); err != nil {
				return body, false, err
			}
			onFirstData = nil
		}
		body = append(body, data...)
		if f.StreamEnded() {
			return body, f.Length == 0, nil
		}
		if replenish && f.Length > 0 {
			if err = p.framer.WriteWindowUpdate(0, f.Length); err == nil {
				err = p.framer.WriteWindowUpdate(id, f.Length)
			}
			if err != nil {
				return body, false, err
			}
			streamCredit += int64(f.Length)
			connectionCredit += int64(f.Length)
		}
	}
}

func (p *http2RxPeer) expectNoData() error {
	quietDeadline := time.Now().Add(httpExpectQuiet)
	for {
		if err := p.conn.SetReadDeadline(quietDeadline); err != nil {
			return err
		}
		_, err := p.reader.Peek(1)
		if deadlineErr := p.conn.SetDeadline(time.Now().Add(6 * time.Second)); deadlineErr != nil {
			return deadlineErr
		}
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			return nil
		}
		if err != nil {
			return err
		}
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return err
		}
		handled, err := p.control(frame)
		if err != nil {
			return err
		}
		if !handled {
			return fmt.Errorf("unexpected %s on stream %d", frame.Header().Type, frame.Header().StreamID)
		}
	}
}

func TestHttp2ExpectQuietFragmentedFrame(t *testing.T) {
	var wire bytes.Buffer
	if err := http2.NewFramer(&wire, nil).WriteWindowUpdate(0, 1); err != nil {
		t.Fatal(err)
	}
	frame := wire.Bytes()
	for _, split := range []int{1, len(frame) - 1} {
		t.Run(fmt.Sprintf("split-%d", split), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, sender := net.Pipe()
				defer conn.Close()
				done := make(chan struct{})
				defer func() {
					sender.Close()
					<-done
				}()
				go func() {
					defer close(done)
					if _, err := sender.Write(frame[:split]); err != nil {
						return
					}
					time.Sleep(2 * httpExpectQuiet)
					_, _ = sender.Write(frame[split:])
				}()
				p := newHttp2RxPeer(conn)
				want := p.window + 1
				if err := p.expectNoData(); err != nil {
					t.Fatal(err)
				}
				if p.window != want {
					t.Fatalf("connection window = %d, want %d after WINDOW_UPDATE", p.window, want)
				}
			})
		})
	}
}

func (p *http2RxPeer) readExpectHeaders() (*http2.MetaHeadersFrame, error) {
	for {
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return nil, err
		}
		if h, ok := frame.(*http2.MetaHeadersFrame); ok {
			return h, nil
		}
		handled, err := p.control(frame)
		if err != nil {
			return nil, err
		}
		if !handled {
			return nil, fmt.Errorf("expected HEADERS, got %s", frame.Header().Type)
		}
	}
}

func Http2ExpectContinueClientTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	var failures []string
	const heldPointerCase = "window update before continue with held pointer"
	cases := append(httpExpectClientCases(),
		httpExpectClientCase{name: "window update before continue", action: "continue", options: "stream"},
		httpExpectClientCase{name: "window update after continue", action: "continue", options: "stream"},
		httpExpectClientCase{name: heldPointerCase, action: "continue", options: "use-ptr"},
		httpExpectClientCase{name: "fragmented upload HEADERS", action: "continue", options: "use-ptr fifo-size 32 header x-long:" + strings.Repeat("h", 24000)})
	for _, tc := range cases {
		waitForClose := tc.action == "reject" && tc.options == ""
		if waitForClose {
			// Let the transport close the session after the inline upload is cancelled.
			tc.options = "wait-for-peer-close"
		}
		listener, scheme := httpExpectListen(s.HostAddr(), "h2", tc.tls)
		release := make(chan struct{})
		done := httpExpectTCPPeer(listener, func(conn net.Conn) error {
			preface := make([]byte, len(http2.ClientPreface))
			if _, err := io.ReadFull(conn, preface); err != nil {
				return err
			}
			if string(preface) != http2.ClientPreface {
				return fmt.Errorf("invalid HTTP/2 client preface")
			}
			p := newHttp2RxPeer(conn)
			window := uint32(1024)
			initial := window
			switch tc.name {
			case "window update before continue", "window update after continue":
				initial = 0
			case heldPointerCase:
				window = 4
			}
			if err := p.framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: initial}); err != nil {
				return err
			}
			h, err := p.readExpectHeaders()
			if err != nil {
				return err
			}
			if strings.Contains(tc.options, "x-long:") && h.HeadersEnded() {
				return fmt.Errorf("request must span HEADERS and CONTINUATION frames")
			}
			var expect string
			for _, field := range h.RegularFields() {
				if field.Name == "expect" {
					expect = field.Value
				}
			}
			ended := h.StreamEnded()
			if tc.action != "empty" && (!strings.EqualFold(expect, "100-continue") || ended) {
				return fmt.Errorf("request HEADERS must contain Expect and leave stream open, got %v", h.Fields)
			}
			id := h.StreamID
			if tc.name == heldPointerCase {
				// Exhaust the open stream's credit while the body pointer is held.
				if err := p.framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
					return err
				}
			}
			if tc.name == "window update before continue" || tc.name == heldPointerCase {
				if err := p.framer.WriteWindowUpdate(id, window); err != nil {
					return err
				}
			}
			final := func(status, body string) error {
				fields := []hpack.HeaderField{{Name: ":status", Value: status},
					{Name: "content-length", Value: strconv.Itoa(len(body))}}
				if err := p.headers(id, fields, false, false); err != nil {
					return err
				}
				return p.data(id, []byte(body), true, 0)
			}
			err = (httpExpectClientPeer{
				quiet:           p.expectNoData,
				setReadDeadline: conn.SetReadDeadline,
				interim: func(status string, fragmented bool) error {
					fields := []hpack.HeaderField{{Name: ":status", Value: status}}
					if !fragmented {
						return p.headers(id, fields, false, false)
					}
					block := http2HeaderBlock(fields...)
					if err := p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:1]}); err != nil {
						return err
					}
					if err := p.expectNoData(); err != nil {
						return fmt.Errorf("before END_HEADERS: %w", err)
					}
					return p.framer.WriteContinuation(id, true, block[1:])
				},
				afterContinue: func() error {
					if tc.name != "window update after continue" {
						return nil
					}
					if err := p.expectNoData(); err != nil {
						return fmt.Errorf("before stream window opened: %w", err)
					}
					return p.framer.WriteWindowUpdate(id, window)
				},
				upload: func(onFirstData func() error) (string, error) {
					if ended {
						return "", nil
					}
					body, _, err := http2TxReadBodyWithStart(p, id, window, true, onFirstData)
					return string(body), err
				},
				final: final,
				abort: func(reset bool) error {
					if !reset {
						return conn.(*net.TCPConn).CloseWrite()
					}
					return p.framer.WriteRSTStream(id, http2.ErrCodeCancel)
				},
				reject: func() error {
					fields := []hpack.HeaderField{{Name: ":status", Value: tc.rejectStatus()},
						{Name: "content-length", Value: strconv.Itoa(len(httpExpectReply))}}
					if err := p.headers(id, fields, false, false); err != nil {
						return err
					}
					if strings.Contains(tc.options, "stream") {
						body, emptyEnd, err := http2TxReadBody(p, id, window, false)
						if err != nil {
							return fmt.Errorf("waiting for empty DATA with END_STREAM on stream %d: %w", id, err)
						}
						if !emptyEnd || len(body) != 0 {
							return fmt.Errorf("cancelled streaming upload must send only empty DATA with END_STREAM, got %d body bytes", len(body))
						}
						return p.data(id, []byte(httpExpectReply), true, 0)
					}
					// A fixed-length upload is reset once the response has finished.
					if err := p.data(id, []byte(httpExpectReply), true, 0); err != nil {
						return err
					}
					for {
						frame, err := p.framer.ReadFrame()
						if err != nil {
							return fmt.Errorf("waiting for RST_STREAM(CANCEL) on stream %d: %w", id, err)
						}
						if reset, ok := frame.(*http2.RSTStreamFrame); ok {
							if reset.StreamID != id || reset.ErrCode != http2.ErrCodeCancel {
								return fmt.Errorf("expected RST_STREAM(CANCEL) on stream %d, got %s on stream %d", id, reset.ErrCode, reset.StreamID)
							}
							return nil
						}
						handled, err := p.control(frame)
						if err != nil {
							return err
						}
						if !handled {
							return fmt.Errorf("expected RST_STREAM(CANCEL) on stream %d, got %s on stream %d", id, frame.Header().Type, frame.Header().StreamID)
						}
					}
				},
			}).exchange(tc)
			if err == nil {
				if !waitForClose {
					<-release
					return nil
				}
				select {
				case <-release:
				case <-time.After(5 * time.Second):
					return fmt.Errorf("waiting for VPP to close the session after the final response")
				}
			}
			return err
		})
		output := httpExpectRunClient(vpp, tc, "http2", scheme+"://"+listener.Addr().String()+"/echo")
		close(release)
		listener.Close()
		if err := <-done; err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tc.name, err))
		} else if err := tc.outputError(output); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", tc.name, err))
		}
	}
	AssertEmpty(failures)
}

func http2ExpectRequest(address, path, length string, expect []string) []hpack.HeaderField {
	fields := http2RxRequest(address, "POST")
	fields[3].Value = path
	if length != "" {
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: length})
	}
	for _, value := range expect {
		fields = append(fields, hpack.HeaderField{Name: "expect", Value: value})
	}
	return fields
}

func (p *http2RxPeer) expectReply(id uint32, status string) []byte {
	headers, err := p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(id, headers.StreamID)
	AssertEqual(status, headers.PseudoValue("status"))
	if status == "100" {
		AssertEqual(false, headers.StreamEnded())
		for _, field := range headers.RegularFields() {
			AssertNotEqual("content-length", field.Name)
		}
		return nil
	}
	if headers.StreamEnded() {
		return nil
	}
	data, nextStatus, err := p.response(id)
	AssertNil(err)
	AssertEmpty(nextStatus, "only one final response is permitted")
	return data
}

func Http2ExpectContinueServerTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://%s", address))
	p := http2RxConnect(address, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1024})
	defer p.conn.Close()
	id := uint32(1)
	for _, tc := range httpExpectServerCases() {
		By(tc.name)
		AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
		length := strconv.Itoa(len(tc.body))
		if tc.streamed {
			length = ""
		}
		fields := http2ExpectRequest(address, tc.path, length, tc.expect)
		if tc.fragmented {
			block := http2HeaderBlock(fields...)
			AssertNil(p.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:len(block)-1]}))
			AssertNil(p.expectNoData(), "no interim response before END_HEADERS")
			AssertNil(p.framer.WriteContinuation(id, true, block[len(block)-1:]))
			p.streams[id] = p.initialWindow
		} else {
			AssertNil(p.headers(id, fields, false, false))
		}
		if tc.ignoreExpect {
			AssertNil(p.expectNoData(), "quoted text must not trigger 100 Continue")
		} else {
			p.expectReply(id, "100")
		}
		other := id + 2
		AssertNil(p.headers(other, http2ExpectRequest(address, "/echo", "0", nil), true, false))
		AssertEmpty(p.expectReply(other, "200"), "another stream must finish while the first awaits its body")
		AssertNil(p.data(id, []byte(tc.body), true, 0))
		AssertEqual(tc.body, string(p.expectReply(id, "200")))
		id += 4
	}
}

func Http2ExpectContinueServerLifecycleTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://%s", address))
	p := http2RxConnect(address)
	defer p.conn.Close()
	expect := []string{"100-continue"}
	By("A known empty request needs only a final response")
	AssertNil(p.headers(1, http2ExpectRequest(address, "/echo", "0", expect), true, false))
	AssertEmpty(p.expectReply(1, "200"))
	By("The CLI can reject from the headers before receiving body bytes")
	AssertNil(p.headers(3, http2ExpectRequest(address, "/show/version", "8", expect), false, false))
	p.expectReply(3, "405")
	AssertNil(p.expectReset(3, http2.ErrCodeNo), "VPP must cancel the open upload after the final response")
	By("A declared body cannot end on the request HEADERS")
	AssertNil(p.headers(5, http2ExpectRequest(address, "/echo", "8", expect), true, true))
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if reset, ok := frame.(*http2.RSTStreamFrame); ok {
			AssertEqual(uint32(5), reset.StreamID)
			AssertEqual(http2.ErrCodeProtocol, reset.ErrCode)
			break
		}
		handled, err := p.control(frame)
		AssertNil(err)
		AssertEqual(true, handled, "expected a reset instead of an interim response")
	}
	By("The CLI waits for the body of a request with an unknown expectation")
	body := "short"
	fields := http2ExpectRequest(address, "/echo", strconv.Itoa(len(body)), []string{"x-unsupported"})
	AssertNil(p.headers(7, fields, false, false))
	AssertNil(p.headers(9, http2ExpectRequest(address, "/echo", "0", nil), true, false))
	AssertEmpty(p.expectReply(9, "200"), "the sibling stream must finish while the body is outstanding")
	AssertNil(p.expectNoData(), "an unknown expectation must not trigger 100 Continue")
	AssertNil(p.data(7, []byte(body), true, 0))
	AssertEqual(body, string(p.expectReply(7, "200")))
}

func http2StreamingTxClient(s *Http2Suite, method, body, options, client string, window uint32, replenish bool) {
	vpp := s.Containers.Vpp.VppInstance
	file := "/tmp/http2-stream-tx.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Port1))
	AssertNil(err)
	defer listener.Close()
	scheme := "http"
	if client == "tls" {
		certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
		AssertNil(err)
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}})
		scheme = "https"
	}
	done := make(chan error, 1)
	go func() {
		run := func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			preface := make([]byte, len(http2.ClientPreface))
			if _, err = io.ReadFull(conn, preface); err != nil {
				return err
			}
			p := newHttp2RxPeer(conn)
			if err = p.framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: window}); err != nil {
				return err
			}
			for {
				frame, err := p.framer.ReadFrame()
				if err != nil {
					return err
				}
				if h, ok := frame.(*http2.MetaHeadersFrame); ok {
					if err = http2TxHeaders(h); err != nil {
						return err
					}
					if strings.Contains(options, "x-long:") && h.HeadersEnded() {
						return fmt.Errorf("expected fragmented streaming HEADERS")
					}
					for _, field := range h.Fields {
						if field.Name == ":method" && field.Value != method {
							return fmt.Errorf("method %s, expected %s", field.Value, method)
						}
					}
					data, emptyEnd, err := http2TxReadBody(p, h.StreamID, window, replenish)
					if err != nil {
						return err
					}
					if string(data) != body {
						return fmt.Errorf("body mismatch: got %d bytes, expected %d", len(data), len(body))
					}
					if (len(body) == 0 || strings.Contains(options, "eof-after-drain")) && !emptyEnd {
						return fmt.Errorf("expected empty DATA with END_STREAM after draining")
					}
					if strings.Contains(options, "close-after-tx") {
						return nil
					}
					// Late credit after END_STREAM must not restart the sender.
					if err = p.framer.WriteWindowUpdate(h.StreamID, 1); err != nil {
						return err
					}
					if err = p.headers(h.StreamID, []hpack.HeaderField{{Name: ":status", Value: "200"},
						{Name: "content-length", Value: "16"}, {Name: "content-type", Value: "text/plain"}}, false, false); err != nil {
						return err
					}
					return p.data(h.StreamID, []byte("request-complete"), true, 0)
				}
				if _, err = p.control(frame); err != nil {
					return err
				}
			}
		}
		done <- run()
	}()
	var output string
	if client == "http client" {
		output = vpp.Vppctl("http client http2 put verbose fifo-size 4k file %s uri http://%s/echo", file, listener.Addr())
	} else {
		output = vpp.Vppctl("http cli client http2 stream method %s fifo-size 4 file %s %s uri %s://%s/echo",
			strings.ToLower(method), file, options, scheme, listener.Addr())
	}
	AssertNil(<-done)
	if !strings.Contains(options, "close-after-tx") {
		AssertContains(output, "request-complete")
	}
}

func Http2ClientStreamingTxTest(s *Http2Suite) {
	for _, tc := range httpStreamingTxCases(strings.Repeat("streaming-tx!", 12000)) {
		By(fmt.Sprintf("%s: %d bytes, %s", tc.method, len(tc.body), tc.options))
		http2StreamingTxClient(s, tc.method, tc.body, tc.options, "http cli client", 1024, true)
	}
}

func Http2ClientStreamingTxWindowTest(s *Http2Suite) {
	// An empty terminator needs no stream or connection flow-control credit.
	http2StreamingTxClient(s, "POST", "", "", "http cli client", 0, false)
	http2StreamingTxClient(s, "PUT", strings.Repeat("x", 65535), "eof-after-drain", "http cli client", 65535, false)
	for _, body := range []string{"", "closed-body"} {
		http2StreamingTxClient(s, "POST", body, "close-after-tx", "http cli client", 1024, true)
	}
}

func Http2ClientPutStreamingTest(s *Http2Suite) {
	http2StreamingTxClient(s, "PUT", strings.Repeat("http-client-put!", 10000), "", "http client", 1024, true)
}

// Streamed uploads need a fresh application session even for same-origin redirects.
func httpPutRedirectHandler(major, status int, body, location, reply string, handled chan<- error) http.Handler {
	firstPeer := make(chan string, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err == nil && (r.ProtoMajor != major || r.Method != "PUT" || r.ContentLength != -1 || string(data) != body) {
			err = fmt.Errorf("redirected upload: %s %s length %d, received %d bytes", r.Method, r.Proto, r.ContentLength, len(data))
		}
		if err == nil {
			switch r.URL.Path {
			case "/start":
				firstPeer <- r.RemoteAddr
				w.Header().Set("Location", location)
				w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
				w.WriteHeader(status)
				_, err = io.WriteString(w, reply)
			case "/destination":
				select {
				case peer := <-firstPeer:
					if peer == r.RemoteAddr {
						err = fmt.Errorf("streamed PUT redirect reused the original connection")
					}
				default:
					err = fmt.Errorf("redirect destination requested before initial upload")
				}
				if err == nil {
					w.Header().Set("Content-Length", "17")
					_, err = io.WriteString(w, "redirect-complete")
				}
			default:
				err = fmt.Errorf("unexpected redirect target %s", r.URL.Path)
			}
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
		handled <- err
	})
}

func httpPutRedirectClient(vpp *VppInstance, major int, address, body string, handled <-chan error) {
	file := "/tmp/http-put-redirect.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	scheme := "http"
	if major == 3 {
		scheme = "https"
	}
	output := vpp.Vppctl("http client http%d put redirect verbose timeout 5 fifo-size 4k file %s uri %s://%s/start", major, file, scheme, address)
	AssertContains(output, "200 OK")
	AssertContains(output, "redirect-complete")
	AssertNotContains(output, "error:")
	for range 2 {
		select {
		case err := <-handled:
			AssertNil(err)
		case <-time.After(5 * time.Second):
			Fail("HTTP peer did not receive both streamed PUT uploads")
		}
	}
}

func Http2ClientPutRedirectTest(s *Http2Suite) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, reply := range []string{"", "redirecting"} {
			func() {
				listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), "0"))
				AssertNil(err)
				defer listener.Close()
				location := "/destination"
				if reply != "" {
					location = "http://" + listener.Addr().String() + location
				}
				body := strings.Repeat("redirect-put!", 10000)
				handled := make(chan error, 2)
				handler := httpPutRedirectHandler(2, status, body, location, reply, handled)
				go func() {
					for {
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						go func() {
							defer conn.Close()
							conn.SetDeadline(time.Now().Add(5 * time.Second))
							(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
						}()
					}
				}()
				httpPutRedirectClient(s.Containers.Vpp.VppInstance, 2, listener.Addr().String(), body, handled)
			}()
		}
	}
}

func Http2ClientStreamingTxContinuationTest(s *Http2Suite) {
	// Fragmented HEADERS must leave the streaming DATA direction open too.
	http2StreamingTxClient(s, "POST", "fragmented-headers", "fifo-size 32 header x-long:"+strings.Repeat("h", 24000),
		"http cli client", 1024, true)
	stats := s.Containers.Vpp.VppInstance.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "requests sent"), stats)
}

func Http2ClientStreamingTxReplyTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("early-reply!", 20000)
	file := "/tmp/http2-stream-reply.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	for _, tc := range []struct{ status, client string }{
		{"100", "http cli client"}, {"200", "http cli client"},
		{"200-known", "http cli client"}, {"413", "http cli client"},
		{"200", "http client"},
	} {
		status := tc.status
		By(tc.client + ": " + status)
		listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
			fields := []hpack.HeaderField{{Name: ":status", Value: strings.TrimSuffix(status, "-known")}}
			if strings.HasPrefix(status, "200") {
				fields = append(fields, hpack.HeaderField{Name: "content-type", Value: "text/plain"})
			}
			if status == "200-known" {
				fields = append(fields, hpack.HeaderField{Name: "content-length", Value: "16"})
			}
			if err := p.headers(id, fields, status == "413", false); err != nil {
				return err
			}
			if status == "413" {
				return nil
			}
			if strings.HasPrefix(status, "200") {
				if err := p.data(id, []byte("request-"), false, 0); err != nil {
					return err
				}
			}
			data, _, err := http2TxReadBody(p, id, 65535, true)
			if err != nil {
				return err
			}
			if string(data) != body {
				return fmt.Errorf("early %s response interrupted request body: got %d of %d bytes", status, len(data), len(body))
			}
			if strings.HasPrefix(status, "200") {
				return p.data(id, []byte("complete"), true, 0)
			}
			return p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "200"}}, true, false)
		})
		var output string
		if tc.client == "http client" {
			output = vpp.Vppctl("http client http2 put verbose timeout 5 fifo-size 4k file %s uri http://%s/echo", file, address)
		} else {
			output = vpp.Vppctl("http cli client http2 stream method post fifo-size 4 file %s tx-delay 0.001 uri http://%s/echo", file, address)
		}
		err := <-done
		listener.Close()
		AssertNil(err)
		if status == "413" {
			AssertContains(output, "response code: 413")
		} else if strings.HasPrefix(status, "200") {
			AssertContains(output, "request-complete")
		} else {
			AssertNotContains(output, "failed")
		}
	}
}

func http2TxReadPrefix(p *http2RxPeer, id uint32, prefix string) error {
	for len(prefix) > 0 {
		frame, err := p.framer.ReadFrame()
		if err != nil {
			return err
		}
		if handled, err := p.control(frame); handled {
			if err != nil {
				return err
			}
			continue
		}
		data, ok := frame.(*http2.DataFrame)
		if !ok || data.StreamID != id || data.StreamEnded() {
			return fmt.Errorf("expected unfinished request DATA on stream %d, got %v", id, frame)
		}
		payload := data.Data()
		if len(payload) == 0 || int(data.Length) != len(payload) || !strings.HasPrefix(prefix, string(payload)) {
			return fmt.Errorf("unexpected first request bytes or stream credit exceeded")
		}
		prefix = prefix[len(payload):]
	}
	return nil
}

func Http2ClientFixedTxReplyTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("early-fixed-reply!", 6000)
	file := "/tmp/http2-fixed-reply.txt"
	AssertNil(vpp.Container.CreateFile(file, body))
	const window = 1024
	for _, options := range []string{"", "use-ptr"} {
		for _, knownLength := range []bool{false, true} {
			By(fmt.Sprintf("fixed upload options %q with known response length %t", options, knownLength))
			listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
				if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "100"}}, false, false); err != nil {
					return err
				}
				if err := http2TxReadPrefix(p, id, body[:window]); err != nil {
					return err
				}
				fields := []hpack.HeaderField{{Name: ":status", Value: "200"}}
				if knownLength {
					fields = append(fields, hpack.HeaderField{Name: "content-length", Value: "16"})
				}
				if err := p.headers(id, fields, false, true); err != nil {
					return err
				}
				if err := p.data(id, []byte("request-"), false, 0); err != nil {
					return err
				}
				if err := p.expectNoData(); err != nil {
					return err
				}
				if err := p.framer.WriteWindowUpdate(0, window); err != nil {
					return err
				}
				if err := p.framer.WriteWindowUpdate(id, window); err != nil {
					return err
				}
				rest, _, err := http2TxReadBody(p, id, window, true)
				if err != nil {
					return fmt.Errorf("reading upload after early 200: %w", err)
				}
				if string(rest) != body[window:] {
					return fmt.Errorf("early 200 interrupted request body, got %d of %d bytes", window+len(rest), len(body))
				}
				return p.data(id, []byte("complete"), true, 0)
			}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
			output := vpp.Vppctl("http cli client http2 %s method post fifo-size 4 file %s header Expect:100-continue uri http://%s/echo",
				options, file, address)
			err := <-done
			listener.Close()
			AssertNil(err)
			AssertContains(output, "request-complete")
		}
	}
}

type http2QueuedRequestCase struct {
	endResponse      bool
	resetUpload      bool
	flushOnQueue     bool
	cancelHeldUpload bool
}

func http2ClientQueuedRequest(s *Http2Suite, tc http2QueuedRequestCase) {
	vpp := s.Containers.Vpp.VppInstance
	const window = 1024
	const reply = "follow-up-complete"
	body := strings.Repeat("pointer-upload!", 128)
	listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
		sendContinue := func(streamID uint32) error {
			return p.headers(streamID, []hpack.HeaderField{{Name: ":status", Value: "100"}}, false, false)
		}
		if tc.cancelHeldUpload {
			if err := httpWaitClientSession(context.Background(), vpp, 3, func(output string) bool {
				return strings.Contains(output, "tx-ptr-wait-continue") && strings.Contains(output, "Tx fifo: cursize 8 ")
			}); err != nil {
				return fmt.Errorf("waiting for the first upload pointer to be held: %w", err)
			}
		} else {
			if !tc.flushOnQueue {
				if err := sendContinue(id); err != nil {
					return err
				}
			}
			if err := http2TxReadPrefix(p, id, body[:window]); err != nil {
				return fmt.Errorf("reading the initial upload up to its stream window: %w", err)
			}
		}
		respond := func(streamID uint32, payload string, end bool) error {
			if err := p.headers(streamID, []hpack.HeaderField{{Name: ":status", Value: "200"},
				{Name: "content-length", Value: strconv.Itoa(len(payload))}}, false, false); err != nil {
				return err
			}
			return p.data(streamID, []byte(payload), end, 0)
		}
		if err := respond(id, "first-response", tc.endResponse); err != nil {
			return err
		}
		pendingUpload := "peer_wnd 0"
		if tc.cancelHeldUpload {
			pendingUpload = "tx-cancelled"
		}
		if err := httpWaitClientSession(context.Background(), vpp, 3, func(output string) bool {
			return strings.Contains(output, pendingUpload) && strings.Contains(output, "descheduled") &&
				strings.Contains(output, "rx-eof") == tc.endResponse && httpClientFollowUpQueued(output)
		}); err != nil {
			return fmt.Errorf("follow-up request must remain queued after its TX event while the first stream is active: %w", err)
		}

		switch {
		case tc.cancelHeldUpload:
			if err := p.data(id, nil, true, 0); err != nil {
				return err
			}
			if err := p.expectReset(id, http2.ErrCodeCancel); err != nil {
				return fmt.Errorf("waiting for cancellation of the first upload after END_STREAM: %w", err)
			}
		case tc.resetUpload:
			if err := p.framer.WriteRSTStream(id, http2.ErrCodeNo); err != nil {
				return err
			}
		default:
			remaining := body[window:]
			if err := p.framer.WriteWindowUpdate(id, uint32(len(remaining))); err != nil {
				return err
			}
			sent, emptyEnd, err := http2TxReadBody(p, id, uint32(len(remaining)), false)
			if err != nil || emptyEnd || string(sent) != remaining {
				return fmt.Errorf("expected remaining first upload with END_STREAM, got %d bytes: %v", len(sent), err)
			}
		}
		h, err := p.readExpectHeaders()
		if err != nil {
			return fmt.Errorf("waiting for follow-up HEADERS on the same connection: %w", err)
		}
		if h.StreamID != id+2 || h.StreamEnded() || h.PseudoValue("method") != "POST" ||
			h.PseudoValue("path") != "/echo" {
			return fmt.Errorf("unexpected follow-up HEADERS on stream %d: %v", h.StreamID, h.Fields)
		}
		hasExpect := false
		for _, field := range h.RegularFields() {
			hasExpect = hasExpect || field.Name == "expect" && field.Value == "100-continue"
		}
		if !hasExpect {
			return fmt.Errorf("follow-up HEADERS lack Expect: 100-continue")
		}
		// The flush case relies on the single release posted when the follow-up was queued.
		if !tc.flushOnQueue {
			if err := sendContinue(h.StreamID); err != nil {
				return err
			}
		}
		sent, emptyEnd, err := http2TxReadBody(p, h.StreamID, window, true)
		if err != nil || emptyEnd || string(sent) != body {
			return fmt.Errorf("waiting for follow-up DATA with END_STREAM on stream %d: got %d bytes: %v",
				h.StreamID, len(sent), err)
		}
		return respond(h.StreamID, reply, true)
	}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
	defer listener.Close()

	options := ""
	if tc.flushOnQueue {
		options = "flush-on-queue"
	}
	output := vpp.Vppctl("http cli client http2 use-ptr method post repeat 2 data %s header Expect:100-continue %s uri http://%s/echo",
		body, options, address)
	listener.Close()
	AssertNil(<-done, output)
	AssertEqual(reply, strings.TrimSpace(output))
}

func Http2ClientQueuedRequestAfterResetTest(s *Http2Suite) {
	http2ClientQueuedRequest(s, http2QueuedRequestCase{resetUpload: true})
}

func Http2ClientQueuedRequestAfterUploadTest(s *Http2Suite) {
	http2ClientQueuedRequest(s, http2QueuedRequestCase{endResponse: true})
}

func Http2ClientQueuedRequestAfterCancelTest(s *Http2Suite) {
	http2ClientQueuedRequest(s, http2QueuedRequestCase{cancelHeldUpload: true})
}

func Http2ClientQueuedRequestFlushTest(s *Http2Suite) {
	By("resetting the first stream after END_STREAM")
	http2ClientQueuedRequest(s, http2QueuedRequestCase{endResponse: true, resetUpload: true, flushOnQueue: true})
	By("resetting the first stream after delivering its body without END_STREAM")
	http2ClientQueuedRequest(s, http2QueuedRequestCase{resetUpload: true, flushOnQueue: true})
	By("letting the first upload finish after the follow-up flush")
	http2ClientQueuedRequest(s, http2QueuedRequestCase{endResponse: true, flushOnQueue: true})
}

func Http2HeadStreamingTxReplyTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	body := strings.Repeat("head-upload", 200)
	for _, endInHeaders := range []bool{true, false} {
		for _, window := range []uint32{0, 1024} {
			for _, options := range []string{"", "eof-after-drain"} {
				By(fmt.Sprintf("HEAD END_STREAM in headers=%t, upload window=%d, options=%q", endInHeaders, window, options))
				listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
					if err := p.headers(id, []hpack.HeaderField{{Name: ":status", Value: "200"},
						{Name: "content-length", Value: "42"}}, endInHeaders, false); err != nil {
						return err
					}
					if !endInHeaders {
						time.Sleep(10 * time.Millisecond)
						if err := p.data(id, nil, true, 0); err != nil {
							return err
						}
					}
					// Unblock TX in a later RX event after the response completes.
					time.Sleep(100 * time.Millisecond)
					if err := p.framer.WriteWindowUpdate(id, uint32(len(body))-window); err != nil {
						return err
					}
					data, _, err := http2TxReadBody(p, id, uint32(len(body)), false)
					if err != nil {
						return err
					}
					if string(data) != body {
						return fmt.Errorf("HEAD response interrupted upload: got %d of %d bytes", len(data), len(body))
					}
					return nil
				}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
				output := vpp.Vppctl("http cli client http2 stream method head fifo-size 4 %s data %s uri http://%s/echo", options, body, address)
				err := <-done
				AssertNil(listener.Close())
				AssertNil(err)
				AssertEmpty(strings.TrimSpace(output), "HEAD must deliver metadata without response body bytes")
			}
		}
	}
}

func Http2ClientStreamingTxCancelTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	file := "/tmp/http2-stream-cancel.txt"
	AssertNil(vpp.Container.CreateFile(file, strings.Repeat("early-reply!", 20000)))
	for _, window := range []uint32{0, 1024} {
		for _, streamingResponse := range []bool{false, true} {
			By(fmt.Sprintf("cancel upload with window %d, streamed response %t", window, streamingResponse))
			listener, address, done := http2RxServer(s, func(p *http2RxPeer, id uint32) error {
				fields := []hpack.HeaderField{{Name: ":status", Value: "413"}}
				if !streamingResponse {
					fields = append(fields, hpack.HeaderField{Name: "content-length", Value: "16"})
				}
				if err := p.headers(id, fields, false, false); err != nil {
					return err
				}
				// Keep the response open until the request direction has ended.
				// No WINDOW_UPDATE is needed to send its empty terminator.
				data, emptyEnd, err := http2TxReadBody(p, id, window, false)
				if err != nil {
					return err
				}
				if !emptyEnd || len(data) > int(window) {
					return fmt.Errorf("cancelled upload must end with empty DATA within stream credit")
				}
				return p.data(id, []byte("request-rejected"), true, 0)
			}, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
			output := vpp.Vppctl("http cli client http2 stream method post fifo-size 4 file %s tx-delay 0.001 uri http://%s/echo", file, address)
			err := <-done
			listener.Close()
			AssertNil(err)
			AssertContains(output, "request-rejected")
		}
	}
}

func http2StreamingTxResponse(p *http2RxPeer, id uint32, window uint32, replenish bool) ([]byte, bool) {
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if h, ok := frame.(*http2.MetaHeadersFrame); ok {
			AssertEqual(id, h.StreamID)
			AssertNil(http2TxHeaders(h))
			body, emptyEnd, err := http2TxReadBody(p, id, window, replenish)
			AssertNil(err)
			return body, emptyEnd
		}
		_, err = p.control(frame)
		AssertNil(err)
	}
}

func Http2ServerStreamingTxTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1024})
	defer p.conn.Close()
	id := uint32(1)
	for _, tc := range httpStreamingServerTxCases(strings.Repeat("stream-response!", 10000)) {
		By(fmt.Sprintf("%s %s: %d bytes", tc.method, tc.path, len(tc.body)))
		AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
		fields := http2RxRequest(address, tc.method, strconv.Itoa(len(tc.body)))
		fields[3].Value = tc.path
		AssertNil(p.headers(id, fields, len(tc.body) == 0, false))
		if len(tc.body) > 0 {
			AssertNil(p.data(id, []byte(tc.body), true, 0))
		}
		data, emptyEnd := http2StreamingTxResponse(p, id, 1024, true)
		AssertEqual(tc.body, string(data))
		if len(tc.body) == 0 || tc.path == "/echo-stream-drain" {
			AssertEqual(true, emptyEnd)
		}
		id += 2
	}
}

func Http2ServerStreamingTxWindowTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	streamStalls := func() int {
		return HttpStatTotal(vpp.Vppctl("show http stats version 2"), "stream tx window stalls")
	}
	for _, body := range []string{"", strings.Repeat("x", 65535)} {
		window := uint32(len(body))
		p := http2RxConnect(address, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
		fields := http2RxRequest(address, "POST", strconv.Itoa(len(body)))
		fields[3].Value = "/echo-stream-drain"
		AssertNil(p.headers(1, fields, len(body) == 0, false))
		if len(body) > 0 {
			AssertNil(p.data(1, []byte(body), true, 0))
		}
		data, emptyEnd := http2StreamingTxResponse(p, 1, window, false)
		AssertEqual(body, string(data))
		AssertEqual(true, emptyEnd)
		p.conn.Close()
	}
	AssertEqual(0, streamStalls(), "empty terminators need no stream credit")

	body := "stream credit"
	p := http2RxConnect(address, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	defer p.conn.Close()
	fields := http2RxRequest(address, "POST", strconv.Itoa(len(body)))
	fields[3].Value = "/echo-stream-drain"
	AssertNil(p.headers(1, fields, false, false))
	AssertNil(p.data(1, []byte(body), true, 0))
	Eventually(streamStalls, "5s", "20ms").Should(Equal(1))
	AssertNil(p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)))
	AssertNil(p.framer.WriteWindowUpdate(1, 1))
	Eventually(streamStalls, "5s", "20ms").Should(Equal(2))
	AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
	AssertNil(p.framer.WriteWindowUpdate(1, uint32(len(body)-1)))
	h, err := p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(1), h.StreamID)
	AssertNil(http2TxHeaders(h))
	data, _, err := http2TxReadBody(p, 1, uint32(len(body)), false)
	AssertNil(err)
	AssertEqual(body, string(data))
	AssertEqual(2, streamStalls())
	AssertEqual(2, HttpStatTotal(vpp.Vppctl("show http stats"), "stream tx window stalls"))
	for _, version := range []int{1, 3} {
		stats := vpp.Vppctl("show http stats version %d", version)
		AssertNotContains(stats, "stream tx window stalls")
		AssertEqual(0, HttpStatTotal(stats, "ts tx fifo efull"))
	}
}

func Http2ServerStreamingTxEOFWindowTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	connectionStalls := func() int {
		return HttpStatTotal(vpp.Vppctl("show http stats version 2"), "connection tx window stalls")
	}
	p := http2RxConnect(address)
	defer p.conn.Close()

	// Exhaust connection credit without replenishing it after reading DATA.
	body := strings.Repeat("x", 65535)
	fields := http2RxRequest(address, "POST", strconv.Itoa(len(body)))
	fields[3].Value = "/echo-stream-drain"
	AssertNil(p.headers(1, fields, false, false))
	AssertNil(p.data(1, []byte(body), true, 0))
	data, emptyEnd := http2StreamingTxResponse(p, 1, 65535, false)
	AssertEqual(body, string(data))
	AssertEqual(true, emptyEnd)

	const streams = 40 // More empty END_STREAM frames than one scheduler pass can send.
	var batch bytes.Buffer
	framer := http2.NewFramer(&batch, nil)
	fields = http2RxRequest(address, "POST", "0")
	fields[3].Value = "/echo-stream-drain"
	for i := uint32(0); i < streams; i++ {
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 3 + i*2,
			EndHeaders: true, EndStream: true, BlockFragment: http2HeaderBlock(fields...)}))
	}
	_, err := p.conn.Write(batch.Bytes())
	AssertNil(err)
	AssertNil(p.conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
	ended := make(map[uint32]bool)
	for len(ended) < streams {
		frame, err := p.framer.ReadFrame()
		AssertNil(err, fmt.Sprintf("only %d/%d empty responses completed without connection credit", len(ended), streams))
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			AssertNil(http2TxHeaders(f))
			AssertContains(f.Fields, hpack.HeaderField{Name: ":status", Value: "200"})
		case *http2.DataFrame:
			AssertEqual(true, f.StreamID >= 3 && f.StreamID < 3+2*streams)
			AssertEmpty(f.Data())
			AssertEqual(true, f.StreamEnded())
			ended[f.StreamID] = true
		default:
			_, err := p.control(frame)
			AssertNil(err)
		}
	}
	AssertEqual(0, connectionStalls(), "empty terminators need no connection credit")

	// Queue nonempty responses on two streams with the connection window still at zero.
	const chunk = "conn credit"
	fields = http2RxRequest(address, "POST", strconv.Itoa(len(chunk)))
	fields[3].Value = "/echo-stream-drain"
	for i := uint32(0); i < 2; i++ {
		firstID := 3 + 2*streams + 4*i
		secondID := firstID + 2
		AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
		for _, id := range []uint32{firstID, secondID} {
			AssertNil(p.headers(id, fields, false, false))
			AssertNil(p.data(id, []byte(chunk), true, 0))
		}
		headers := make(map[uint32]bool)
		for len(headers) < 2 {
			h, err := p.readExpectHeaders()
			AssertNil(err)
			AssertEqual(true, h.StreamID == firstID || h.StreamID == secondID)
			AssertNil(http2TxHeaders(h))
			headers[h.StreamID] = true
		}
		Eventually(connectionStalls, "5s", "20ms").Should(Equal(int(i + 1)))
		AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
		AssertNil(p.framer.WriteWindowUpdate(0, 2*uint32(len(chunk))))
		received := make(map[uint32]string)
		ended := make(map[uint32]bool)
		for len(ended) < 2 {
			frame, err := p.framer.ReadFrame()
			AssertNil(err)
			if data, ok := frame.(*http2.DataFrame); ok {
				AssertEqual(true, headers[data.StreamID])
				received[data.StreamID] += string(data.Data())
				if data.StreamEnded() {
					ended[data.StreamID] = true
				}
			} else {
				handled, err := p.control(frame)
				AssertNil(err)
				AssertEqual(true, handled)
			}
		}
		AssertEqual(chunk, received[firstID])
		AssertEqual(chunk, received[secondID])
		AssertEqual(int(i+1), connectionStalls())
	}
	AssertEqual(0, HttpStatTotal(vpp.Vppctl("show http stats version 2"), "stream tx window stalls"))
}

func Http2ServerStreamingTxResetTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1024})
	defer p.conn.Close()
	body := strings.Repeat("reset-stream!", 10000)
	fields := http2RxRequest(address, "POST", strconv.Itoa(len(body)))
	fields[3].Value = "/echo-stream"
	AssertNil(p.headers(1, fields, false, false))
	AssertNil(p.data(1, []byte(body), true, 0))
	for {
		frame, err := p.framer.ReadFrame()
		AssertNil(err)
		if data, ok := frame.(*http2.DataFrame); ok {
			AssertEqual(uint32(1), data.StreamID)
			AssertNil(p.framer.WriteWindowUpdate(0, data.Length))
			break
		}
		if h, ok := frame.(*http2.MetaHeadersFrame); ok {
			AssertNil(http2TxHeaders(h))
		} else {
			_, err = p.control(frame)
			AssertNil(err)
		}
	}
	AssertNil(p.framer.WriteRSTStream(1, http2.ErrCodeCancel))
	// A valid reset on the now-closed stream still contributes to the frame counters.
	AssertNil(p.framer.WriteRSTStream(1, http2.ErrCode(0xfffffffe)))
	// Resetting a blocked streaming sender must preserve the shared connection.
	fields = http2RxRequest(address, "GET")
	fields[3].Value = "/echo-stream"
	AssertNil(p.headers(3, fields, true, false))
	data, emptyEnd := http2StreamingTxResponse(p, 3, 1024, true)
	AssertEmpty(data)
	AssertEqual(true, emptyEnd)

	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "streams reset by peer"), stats)
	AssertEqual(2, HttpStatTotal(stats, "rst stream frames received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "rst stream received CANCEL"), stats)
	AssertEqual(1, HttpStatTotal(stats, "rst stream received UNKNOWN"), stats)
	AssertEqual(2, HttpStatTotal(vpp.Vppctl("show http stats"), "rst stream frames received"))
	AssertNotContains(vpp.Vppctl("show http stats version 3"), "rst stream frames received")

	var workers uint64
	for thread := range s.CpusPerVppContainer {
		stats := vpp.Vppctl("show http stats version 2 thread %d", thread)
		values := StatTableValues(stats, "rst stream received UNKNOWN")
		AssertEqual(2, len(values), stats)
		AssertEqual(uint64(1), values[0], stats)
		workers += values[1]
	}
	AssertEqual(uint64(1), workers)
}

func Http2InvalidStreamFrameStatsTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()

	const id = 1
	AssertNil(p.headers(id, http2RxRequest(address, "POST", "1"), false, false))
	for i, tc := range []struct {
		name string
		kind http2.FrameType
		data []byte
		code http2.ErrCode
	}{
		{"zero WINDOW_UPDATE on an open stream", http2.FrameWindowUpdate, make([]byte, 4), http2.ErrCodeProtocol},
		{"zero WINDOW_UPDATE after the request was freed", http2.FrameWindowUpdate, make([]byte, 4), http2.ErrCodeProtocol},
		{"DATA after the request was freed", http2.FrameData, []byte("x"), http2.ErrCodeStreamClosed},
	} {
		By(tc.name)
		AssertNil(p.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		AssertNil(p.framer.WriteRawFrame(tc.kind, 0, id, tc.data))
		for {
			frame, err := p.framer.ReadFrame()
			AssertNil(err)
			if reset, ok := frame.(*http2.RSTStreamFrame); ok {
				AssertEqual(uint32(id), reset.StreamID)
				AssertEqual(tc.code, reset.ErrCode)
				break
			}
			handled, err := p.control(frame)
			AssertNil(err)
			AssertEqual(true, handled, fmt.Sprintf("unexpected frame before RST_STREAM %T", frame))
		}

		// The first reset releases the request before the scheduler emits RST_STREAM.
		stats := vpp.Vppctl("show http stats version 2")
		AssertEqual(1, HttpStatTotal(stats, "application streams closed"), stats)
		AssertEqual(i+1, HttpStatTotal(stats, "streams protocol error"), stats)
		AssertEqual(i+1, HttpStatTotal(stats, "streams reset by protocol"), stats)
		AssertEqual(i+1, HttpStatTotal(stats, "rst stream frames sent"), stats)
		AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	}
}

func Http2StreamingTxTlsTest(s *Http2Suite) {
	body := strings.Repeat("tls-streaming!", 10000)
	http2StreamingTxClient(s, "PUT", body, "eof-after-drain", "tls", 1024, true)
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri https://" + address))
	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	AssertNil(err)
	defer conn.Close()
	AssertEqual("h2", conn.ConnectionState().NegotiatedProtocol)
	// Read SETTINGS before uploading into the deliberately small receive FIFO.
	p := http2RxHandshake(conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1024})
	fields := http2RxRequest(address, "PUT", strconv.Itoa(len(body)))
	fields[1].Value = "https"
	fields[3].Value = "/echo-stream"
	AssertNil(p.headers(1, fields, false, false))
	AssertNil(p.data(1, []byte(body), true, 0))
	data, _ := http2StreamingTxResponse(p, 1, 1024, true)
	AssertEqual(body, string(data))
}

func Http2ServerStreamingTxExchangeTest(s *Http2Suite) {
	http2StreamingTxExchange(s, []string{"/echo-stream", "/echo-stream-drain", "/echo-stream-close"},
		[]string{"", strings.Repeat("both-directions!", 10000)})
}

func http2StreamingTxExchange(s *Http2Suite, paths, bodies []string) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	p := http2RxConnect(address)
	defer p.conn.Close()
	id := uint32(1)
	for _, path := range paths {
		for _, body := range bodies {
			AssertNil(p.conn.SetDeadline(time.Now().Add(5 * time.Second)))
			fields := http2RxRequest(address, "POST")
			fields[3].Value = path
			AssertNil(p.headers(id, fields, false, false))
			AssertNil(p.data(id, []byte(body), true, 0))
			data, _ := http2StreamingTxResponse(p, id, 65535, true)
			AssertEqual(body, string(data))
			id += 2
		}
	}
	var output string
	for range 100 {
		output = vpp.Vppctl("show session verbose")
		if !strings.Contains(output, " closed ") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	AssertNotContains(output, " closed ")
}

func Http2ServerExtraDataTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.VppAddr() + ":" + s.Ports.Port1
	Log(vpp.Vppctl("http tps uri http://" + serverAddress + " no-zc"))

	conn, err := net.DialTimeout("tcp", serverAddress, 5*time.Second)
	AssertNil(err, fmt.Sprint(err))
	defer conn.Close()
	block := http2HeaderBlock(hpack.HeaderField{Name: ":method", Value: "POST"},
		hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":path", Value: "/test"},
		hpack.HeaderField{Name: ":authority", Value: serverAddress},
		hpack.HeaderField{Name: "content-length", Value: "5"})
	var out bytes.Buffer
	out.WriteString(http2.ClientPreface)
	w := http2.NewFramer(&out, nil)
	w.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100})
	w.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true})
	// body longer than its content-length
	w.WriteData(1, false, []byte("hello"))
	w.WriteData(1, true, []byte("x"))
	_, err = conn.Write(out.Bytes())
	AssertNil(err, fmt.Sprint(err))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, conn)

	o := vpp.Vppctl("show http stats")
	Log(o)
	AssertEqual(1, HttpStatTotal(o, "connections protocol error"))
}

func Http2ServerDeferredCleanupTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http cli server fifo-size 4 uri http://" + address))
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	reader := http2.NewFramer(conn, conn)
	reader.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	block := http2HeaderBlock(hpack.HeaderField{Name: ":method", Value: "POST"},
		hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":path", Value: "/echo"},
		hpack.HeaderField{Name: ":authority", Value: address},
		hpack.HeaderField{Name: "content-length", Value: "1"})

	streamID := uint32(1)
	for round := range 2 {
		var out bytes.Buffer
		writer := http2.NewFramer(&out, nil)
		if round == 0 {
			out.WriteString(http2.ClientPreface)
			AssertNil(writer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}))
		}
		pending := make(map[uint32]bool)
		bodies := make(map[uint32]string)
		for i := range 12 {
			AssertNil(writer.WriteHeaders(http2.HeadersFrameParam{
				StreamID: streamID, BlockFragment: block, EndHeaders: true,
			}))
			switch i % 3 {
			case 0:
				// Reject an oversized body before app acceptance can run.
				AssertNil(writer.WriteData(streamID, true, []byte("xx")))
				pending[streamID] = false
			case 1:
				AssertNil(writer.WriteRSTStream(streamID, http2.ErrCodeCancel))
			case 2:
				AssertNil(writer.WriteData(streamID, true, []byte("x")))
				pending[streamID] = true
			}
			streamID += 2
		}
		_, err = conn.Write(out.Bytes())
		AssertNil(err)
		for len(pending) != 0 {
			frame, err := reader.ReadFrame()
			AssertNil(err)
			switch frame := frame.(type) {
			case *http2.SettingsFrame:
				if !frame.IsAck() {
					AssertNil(reader.WriteSettingsAck())
				}
			case *http2.RSTStreamFrame:
				body, expected := pending[frame.StreamID]
				AssertEqual(true, expected && !body, "unexpected stream reset")
				AssertEqual(http2.ErrCodeProtocol, frame.ErrCode)
				delete(pending, frame.StreamID)
			case *http2.MetaHeadersFrame:
				AssertEqual(true, pending[frame.StreamID], "response on a reset stream")
				AssertEqual("200", frame.PseudoValue("status"))
			case *http2.DataFrame:
				AssertEqual(true, pending[frame.StreamID], "data on a reset stream")
				bodies[frame.StreamID] += string(frame.Data())
				if frame.StreamEnded() {
					AssertEqual("x", bodies[frame.StreamID])
					delete(pending, frame.StreamID)
				}
			case *http2.GoAwayFrame:
				Fail(fmt.Sprintf("unexpected GOAWAY: %v", frame.ErrCode))
			}
		}
	}
	// Destroy the parent connection with child cleanup notifications pending.
	var out bytes.Buffer
	writer := http2.NewFramer(&out, nil)
	for range 12 {
		AssertNil(writer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: streamID, BlockFragment: block, EndHeaders: true,
		}))
		AssertNil(writer.WriteRSTStream(streamID, http2.ErrCodeCancel))
		streamID += 2
	}
	_, err = conn.Write(out.Bytes())
	AssertNil(err)
	AssertNil(conn.Close())
	var output string
	for range 50 {
		output = vpp.Vppctl("show http")
		if strings.Contains(output, "Thread 0: ctx pool 2/") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	AssertContains(output, "Thread 0: ctx pool 2/", "HTTP/2 contexts were not released")
}

func http2ClientPostFile(s *Http2Suite, usePtr bool, fileSize int) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port2

	fileName := "/tmp/test_file.txt"
	Log(vpp.Container.Exec(false, "fallocate -l "+strconv.Itoa(fileSize)+" "+fileName))
	Log(vpp.Container.Exec(false, "ls -la "+fileName))

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	uri := "https://" + serverAddress + "/test_upload"
	cmd := "http client post verbose uri " + uri + " file " + fileName
	if usePtr {
		cmd += " use-ptr"
	}
	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
}

func Http2ClientPostTest(s *Http2Suite) {
	http2ClientPostFile(s, false, 131072)
}

func Http2ClientPostPtrTest(s *Http2Suite) {
	http2ClientPostFile(s, true, 131072)
}

func Http2ClientGetRepeatTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port2

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	uri := "https://" + serverAddress + "/64B"
	cmd := fmt.Sprintf("http client http2 repeat %d uri %s", 10, uri)
	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "10 request(s)")
}

func Http2ClientMultiplexingTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port2

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	baseline := vpp.Vppctl("show session")
	uri := "https://" + serverAddress + "/httpTestFile"
	cmd := fmt.Sprintf("http client http2 streams %d repeat %d uri %s", 10, 20, uri)
	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "20 request(s)")
	logPath := s.Containers.NginxServer.GetHostWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	Log(string(logContents))
	AssertNil(err)
	AssertContains(string(logContents), "conn_reqs=20")

	Eventually(func() string {
		return vpp.Vppctl("show session")
	}, 10*time.Second, 100*time.Millisecond).Should(Equal(baseline), "TCP and HTTP/2 sessions must be freed")
}

func Http2ClientMultiplexingMWTest(s *Http2Suite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()

	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port2

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	uri := "https://" + serverAddress + "/httpTestFile"
	cmd := fmt.Sprintf("http client http2 sessions 2 streams %d repeat %d uri %s", 5, 20, uri)
	o := vpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "20 request(s)")
	logPath := s.Containers.NginxServer.GetHostWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	Log(string(logContents))
	AssertNil(err)
	AssertEqual(2, strings.Count(string(logContents), "conn_reqs=10"))
}

func Http2ClientContinuationTest(s *VethsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1

	s.Containers.ServerVpp.VppInstance.Vppctl("http tps uri https://" + serverAddress + " no-zc")

	uri := fmt.Sprintf("https://%s/test_file_64?test_header=32k", serverAddress)
	o := s.Containers.ClientVpp.VppInstance.Vppctl("http client fifo-size 128k verbose save-to response.txt uri " + uri)
	Log(o)
	AssertContains(o, "HTTP/2 200 OK")
	AssertGreaterEqual(strings.Count(o, "x"), 32768)
	stats := s.Containers.ServerVpp.VppInstance.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "responses sent"), stats)
	AssertEqual(1, HttpStatTotal(stats, "responses sent 2xx"), stats)
	stats = s.Containers.ClientVpp.VppInstance.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "responses received"), stats)
	AssertEqual(1, HttpStatTotal(stats, "responses received 2xx"), stats)
}

func Http2ClientMemLeakTest(s *Http2Suite) {
	s.SkipUnlessLeakCheck()

	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.HostAddr() + ":" + s.Ports.Port1

	s.CreateNginxServer()
	AssertNil(s.Containers.NginxServer.Start())

	uri := "http://" + serverAddress + "/64B"

	/* no goVPP less noise */
	vpp.Disconnect()

	/* warmup requests (FIB, pools) */
	cmd := fmt.Sprintf("http client verbose http2 uri %s", uri)
	o := vpp.Vppctl(cmd)
	AssertContains(o, "HTTP/2 200 OK")
	/* do second request because pool is at threshold and will grow again */
	o = vpp.Vppctl(cmd)
	AssertContains(o, "HTTP/2 200 OK")

	/* let's give it some time to clean up sessions, so pool elements can be reused and we have less noise */
	time.Sleep(time.Second * 15)

	vpp.EnableMemoryTrace()
	traces1, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	o = vpp.Vppctl(cmd)
	AssertContains(o, "HTTP/2 200 OK")

	/* let's give it some time to clean up sessions */
	time.Sleep(time.Second * 15)

	traces2, err := vpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	vpp.MemLeakCheck(traces1, traces2)
}

func Http2TsFifoMemPressureMWTest(s *Http2Suite) {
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
	Log(vpp.Vppctl("http static server cache-size 128m www-root " + wwwRootPath + " uri " + serverAddress))

	s.Containers.Curl.ExtraRunningArgs = fmt.Sprintf("/usr/bin/slow_reader.sh %s 1M 15", url)
	s.Containers.Curl.Run()
	Log(vpp.Vppctl("show session"))
	stdout, _ := s.Containers.Curl.GetOutput()
	Log(stdout)
}

type pseudoHeaderCase struct {
	name   string
	fields []hpack.HeaderField
	status int
}

func pseudoHeaderCases(address string) []pseudoHeaderCase {
	base := []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: address}, {Name: ":path", Value: "/test_file_64"}}
	change := func(fields []hpack.HeaderField, name, value string, omit bool) []hpack.HeaderField {
		out := []hpack.HeaderField{}
		for _, f := range fields {
			if f.Name == name {
				if !omit {
					out = append(out, hpack.HeaderField{Name: name, Value: value})
				}
			} else {
				out = append(out, f)
			}
		}
		return out
	}
	cases := []pseudoHeaderCase{{"ordinary request", base, 200}, {name: "empty initial section"}, {name: "empty fragmented initial section"}}
	add := func(name string, fields []hpack.HeaderField, status int) {
		cases = append(cases, pseudoHeaderCase{name, fields, status})
	}
	for _, f := range base {
		add("missing "+f.Name, change(base, f.Name, "", true), 0)
		add("empty "+f.Name, change(base, f.Name, "", false), 0)
		add("duplicate "+f.Name, append(append([]hpack.HeaderField{}, base...), f), 0)
	}
	for _, m := range []string{"BAD METHOD", "G\tET", "G/ET", "G\x00ET", "G\x80ET"} {
		add(fmt.Sprintf("invalid method %q", m), change(base, ":method", m, false), 0)
	}
	add("valid extension method", change(base, ":method", "X-EXTENSION", false), 501)
	add("ampersand in field name", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: "x&name", Value: "value"}), 200)
	add("empty ordinary field value", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: "x-empty", Value: ""}), 200)
	add("empty Content-Length", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: "content-length", Value: ""}), 0)
	for _, values := range [][2]string{{"0", ""}, {"", "0"}, {"0", "0"}, {"0", "1"}, {"", ""}} {
		fields := append([]hpack.HeaderField{}, base...)
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: values[0]},
			hpack.HeaderField{Name: "content-length", Value: values[1]})
		add(fmt.Sprintf("duplicate Content-Length %q", values), fields, 0)
	}
	for _, scheme := range []string{"1https", "ht:tps", "https ", "ht%74ps", "\x80https", "http_", "+http", "http/", "\x00https", "htt\x7fps"} {
		add("invalid scheme "+scheme, change(base, ":scheme", scheme, false), 0)
	}
	add("case-insensitive scheme", change(base, ":scheme", "HTTPS", false), 200)
	for _, scheme := range []string{"http", "masque", "HtTp", "MaSqUe"} {
		add("supported scheme "+scheme, change(base, ":scheme", scheme, false), 200)
	}
	for _, scheme := range []string{"x", "A0+.-"} {
		add("valid unsupported scheme "+scheme, change(base, ":scheme", scheme, false), 421)
	}
	add("valid unsupported scheme", change(base, ":scheme", "web+demo", false), 421)
	add("unsupported scheme without authority", change(change(base, ":scheme", "web+demo", false), ":authority", "", true), 421)
	for _, a := range []string{"bad host", "user@host", ":80", "host:bad", "host:65536", "host/a", "host?q", "host#f", "[::1", "::1", "[gg::1]", "%zz", "host\x00", "host\r", "host\n"} {
		add(fmt.Sprintf("invalid authority %q", a), change(base, ":authority", a, false), 0)
	}
	for _, a := range []string{"[::1]", "[::ffff:192.0.2.1]:443", "[v1.example]:443", "example.com:", "example.com:000443"} {
		add("valid authority "+a, change(base, ":authority", a, false), 200)
	}
	for _, path := range []string{"relative", "*", "/bad#fragment", "/bad%", "/bad%0z", "/bad path", "/bad\\path", "/bad\x00"} {
		add(fmt.Sprintf("invalid path %q", path), change(base, ":path", path, false), 0)
	}
	add("valid path and query", change(base, ":path", "/test_file_64?q=%2f/?", false), 200)
	add("OPTIONS asterisk", change(change(base, ":method", "OPTIONS", false), ":path", "*", false), 405)
	hostOnly := append(change(base, ":authority", "", true), hpack.HeaderField{Name: "host", Value: address})
	add("Host fallback", hostOnly, 200)
	add("matching Host", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: "host", Value: address}), 200)
	add("normalized Host", append(change(base, ":authority", "EXAMPLE.com:443", false), hpack.HeaderField{Name: "host", Value: "example.com"}), 200)
	add("percent-normalized Host", append(change(base, ":authority", "%65XAMPLE.com:443", false), hpack.HeaderField{Name: "host", Value: "example.com"}), 200)
	add("IPv6 normalized Host", append(change(base, ":authority", "[2001:0db8::1]:443", false), hpack.HeaderField{Name: "host", Value: "[2001:db8:0:0:0:0:0:1]"}), 200)
	for _, name := range []string{":method", ":scheme"} {
		fields := change(base, name, map[string]string{":method": "X-EXTENSION", ":scheme": "web+demo"}[name], false)
		add("invalid content length before support response "+name, append(fields, hpack.HeaderField{Name: "content-length", Value: "invalid"}), 0)
	}
	add("mismatched Host", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: "host", Value: "elsewhere"}), 0)
	add("empty Host", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: "host", Value: ""}), 0)
	add("duplicate Host", append(hostOnly, hpack.HeaderField{Name: "host", Value: address}), 0)
	for _, name := range []string{":abcd", ":abcdef", ":abcdefgh", ":abcdefghi", ":status", ":Method"} {
		add("unknown/request-inappropriate "+name, append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: name, Value: "200"}), 0)
	}
	add("pseudo-header after regular field", append(append(append([]hpack.HeaderField{}, base[:3]...), hpack.HeaderField{Name: "x-regular", Value: "value"}), base[3]), 0)
	add("protocol on ordinary method", append(append([]hpack.HeaderField{}, base...), hpack.HeaderField{Name: ":protocol", Value: "websocket"}), 0)
	connect := []hpack.HeaderField{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: address}}
	add("plain CONNECT", connect, 405)
	add("plain CONNECT missing authority", connect[:1], 0)
	add("plain CONNECT with scheme", append(append([]hpack.HeaderField{}, connect...), base[1]), 0)
	add("plain CONNECT with path", append(append([]hpack.HeaderField{}, connect...), base[3]), 0)
	for _, a := range []string{"", "1", "host", "host:", "host:bad", "host:65536", ":443"} {
		add("plain CONNECT invalid target "+a, change(connect, ":authority", a, false), 0)
	}
	add("plain CONNECT IPv6", change(connect, ":authority", "[::1]:443", false), 405)
	extended := append(change(base, ":method", "CONNECT", false), hpack.HeaderField{Name: ":protocol", Value: "websocket"})
	add("extended CONNECT", extended, 405)
	add("extended CONNECT unsupported scheme", change(extended, ":scheme", "web+demo", false), 421)
	for _, scheme := range []string{"", "1https", "ht:tps"} {
		add("extended CONNECT malformed scheme "+scheme, change(extended, ":scheme", scheme, false), 0)
	}
	for _, f := range base {
		add("extended CONNECT missing "+f.Name, change(extended, f.Name, "", true), 0)
	}
	for _, p := range []string{"", "web socket", "websocket\x00", "websocket/13"} {
		add("invalid protocol "+p, change(extended, ":protocol", p, false), 0)
	}
	add("duplicate protocol", append(append([]hpack.HeaderField{}, extended...), hpack.HeaderField{Name: ":protocol", Value: "websocket"}), 0)
	add("unsupported protocol", change(extended, ":protocol", "unknown", false), 501)
	draft := change(base, ":method", "CONNECT-UDP", false)
	add("disabled draft CONNECT-UDP", draft, 501)
	add("draft CONNECT-UDP missing path", change(draft, ":path", "", true), 0)
	add("draft CONNECT-UDP missing scheme", change(draft, ":scheme", "", true), 0)
	add("draft CONNECT-UDP missing port", change(draft, ":authority", "host", false), 0)
	return cases
}

func pseudoResponseCases() []pseudoHeaderCase {
	cases := []pseudoHeaderCase{{name: "empty initial response section"}}
	cases = append(cases, pseudoHeaderCase{name: "empty Content-Length", fields: []hpack.HeaderField{
		{Name: ":status", Value: "200"}, {Name: "content-length", Value: ""},
	}})
	for _, values := range [][2]string{{"0", ""}, {"", "0"}, {"0", "0"}, {"0", "1"}, {"", ""}} {
		cases = append(cases, pseudoHeaderCase{name: fmt.Sprintf("duplicate Content-Length %q", values),
			fields: []hpack.HeaderField{{Name: ":status", Value: "200"},
				{Name: "content-length", Value: values[0]}, {Name: "content-length", Value: values[1]}}})
	}
	for _, status := range []string{"", "20", "2000", "2x0", "099", "600", "101"} {
		cases = append(cases, pseudoHeaderCase{name: "invalid status " + status, fields: []hpack.HeaderField{{Name: ":status", Value: status}}})
	}
	cases = append(cases,
		pseudoHeaderCase{name: "missing status", fields: []hpack.HeaderField{{Name: "server", Value: "test"}}},
		pseudoHeaderCase{name: "duplicate status", fields: []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: ":status", Value: "200"}}},
		pseudoHeaderCase{name: "unknown status-sized pseudo-header", fields: []hpack.HeaderField{{Name: ":foobar", Value: "200"}}},
		pseudoHeaderCase{name: "request pseudo-header in response", fields: []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: ":method", Value: "GET"}}},
		pseudoHeaderCase{name: "status after regular field", fields: []hpack.HeaderField{{Name: "server", Value: "test"}, {Name: ":status", Value: "200"}}},
	)
	return cases
}

func Http2MethodsTest(s *Http2Suite) {
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	s.Containers.Vpp.VppInstance.Vppctl("http cli server fifo-size 4 uri http://" + address)
	transport := &http2.Transport{AllowHTTP: true, DialTLS: func(network, addr string, _ *tls.Config) (net.Conn, error) {
		return net.DialTimeout(network, addr, defaultHttpTimeout)
	}}
	httpMethodsServerTest(&http.Client{Transport: transport, Timeout: defaultHttpTimeout}, "http://"+address)

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = io.WriteString(conn, http2.ClientPreface)
	AssertNil(err)
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	AssertNil(framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}))
	for i, tc := range []struct{ method, path, body, status string }{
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
		id := uint32(2*i + 1)
		block := http2HeaderBlock(hpack.HeaderField{Name: ":method", Value: tc.method},
			hpack.HeaderField{Name: ":scheme", Value: "http"}, hpack.HeaderField{Name: ":authority", Value: address},
			hpack.HeaderField{Name: ":path", Value: tc.path}, hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(tc.body))})
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndHeaders: true, EndStream: tc.body == ""}))
		if tc.body != "" {
			AssertNil(framer.WriteData(id, true, []byte(tc.body)))
		}
		for {
			frame, err := framer.ReadFrame()
			AssertNil(err, fmt.Sprintf("%s %s response on stream %d", tc.method, tc.path, id))
			if settings, ok := frame.(*http2.SettingsFrame); ok && !settings.IsAck() {
				AssertNil(framer.WriteSettingsAck())
			}
			if headers, ok := frame.(*http2.MetaHeadersFrame); ok {
				AssertEqual(id, headers.StreamID)
				AssertEqual(tc.status, headers.PseudoValue("status"))
				if tc.method == "HEAD" && (strings.HasPrefix(tc.path, "/echo") || tc.status == "304") {
					var lengths []string
					for _, field := range headers.Fields {
						if field.Name == "content-length" {
							lengths = append(lengths, field.Value)
						}
						AssertNotEqual("transfer-encoding", field.Name)
					}
					if tc.path == "/echo" {
						AssertEqual([]string{"4"}, lengths)
					} else if tc.path == "/head-304-known" {
						AssertEqual([]string{"42"}, lengths)
					} else {
						AssertEmpty(lengths)
					}
				}
				if tc.method == "OPTIONS" {
					allow := ""
					for _, field := range headers.Fields {
						if field.Name == "allow" {
							allow = field.Value
						}
					}
					expected := "GET, HEAD, OPTIONS"
					if tc.path == "*" {
						expected = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"
					}
					AssertEqual(expected, allow)
				}
				AssertEqual(true, headers.StreamEnded(), "bodyless response must end in HEADERS")
				break
			}
			_, data := frame.(*http2.DataFrame)
			AssertEqual(false, data, "HEAD must not produce DATA frames")
			if goaway, ok := frame.(*http2.GoAwayFrame); ok {
				Fail(fmt.Sprintf("%s %s GOAWAY: %v", tc.method, tc.path, goaway.ErrCode))
			}
			if reset, ok := frame.(*http2.RSTStreamFrame); ok {
				Fail(fmt.Sprintf("%s %s reset stream %d: %v", tc.method, tc.path, reset.StreamID, reset.ErrCode))
			}
		}
	}
}

func http2ReadClientRequest(conn net.Conn) (*http2.Framer, error) {
	if err := conn.SetDeadline(time.Now().Add(defaultHttpTimeout)); err != nil {
		return nil, err
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return nil, err
	}
	if string(preface) != http2.ClientPreface {
		return nil, fmt.Errorf("invalid client preface")
	}
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}); err != nil {
		return nil, err
	}
	return framer, nil
}

func http2ReadRequestHeaders(framer *http2.Framer, method string) (uint32, error) {
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return 0, err
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := framer.WriteSettingsAck(); err != nil {
					return 0, err
				}
			}
		case *http2.MetaHeadersFrame:
			if f.PseudoValue("method") != method {
				return 0, fmt.Errorf("expected %s, got %s", method, f.PseudoValue("method"))
			}
			return f.StreamID, nil
		case *http2.RSTStreamFrame:
			return 0, fmt.Errorf("reset stream %d: %s", f.StreamID, f.ErrCode)
		case *http2.GoAwayFrame:
			return 0, fmt.Errorf("GOAWAY: %s", f.ErrCode)
		}
	}
}

func http2ResponseTests(s *Http2Suite, group string) {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Port1))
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
				framer, err := http2ReadClientRequest(conn)
				if err != nil {
					return err
				}
				id, err := http2ReadRequestHeaders(framer, tc.method)
				if err != nil {
					return err
				}
				var wire bytes.Buffer
				writer := http2.NewFramer(&wire, nil)
				if tc.interim != "" {
					if err = writer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true,
						BlockFragment: http2HeaderBlock(hpack.HeaderField{Name: ":status", Value: tc.interim})}); err != nil {
						return err
					}
				}
				if tc.fragmented {
					if _, err = conn.Write(wire.Bytes()); err != nil {
						return err
					}
					wire.Reset()
					time.Sleep(100 * time.Millisecond)
				}
				fields := []hpack.HeaderField{{Name: ":status", Value: "200"}}
				for _, header := range tc.headers {
					fields = append(fields, hpack.HeaderField{Name: header[0], Value: header[1]})
				}
				if err = writer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true,
					EndStream: tc.body == "" && tc.finish == "", BlockFragment: http2HeaderBlock(fields...)}); err != nil {
					return err
				}
				if tc.body != "" {
					if err = writer.WriteData(id, true, []byte(tc.body)); err != nil {
						return err
					}
				}
				if _, err = conn.Write(wire.Bytes()); err != nil {
					return err
				}
				if tc.finish == "reset" {
					time.Sleep(100 * time.Millisecond)
					if err = framer.WriteRSTStream(id, http2.ErrCodeCancel); err != nil {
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
		started := time.Now()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client %s http2 verbose timeout 1 uri http://%s/test", method, listener.Addr().String())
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

func Http2InterimResponsesTest(s *Http2Suite) { http2ResponseTests(s, "interim") }

func Http2HeadContentLengthTest(s *Http2Suite) { http2ResponseTests(s, "length") }

func Http2HeadClientReuseTest(s *Http2Suite) {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Port1))
	AssertNil(err)
	defer listener.Close()
	var failures []string
	for _, completion := range []string{"headers", "data", "trailers", "fragmented trailers"} {
		AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
		hasTrailers := completion == "trailers" || completion == "fragmented trailers"
		done := make(chan error, 1)
		go func() {
			done <- func() error {
				conn, err := listener.Accept()
				if err != nil {
					return err
				}
				defer conn.Close()
				framer, err := http2ReadClientRequest(conn)
				if err != nil {
					return err
				}
				var encoded bytes.Buffer
				encoder := hpack.NewEncoder(&encoded)
				encode := func(fields ...hpack.HeaderField) ([]byte, error) {
					encoded.Reset()
					for _, field := range fields {
						if err := encoder.WriteField(field); err != nil {
							return nil, err
						}
					}
					return encoded.Bytes(), nil
				}
				trailer := hpack.HeaderField{Name: "x-head-trailer", Value: "retained-after-head-trailers"}
				for i := 0; i < 2; i++ {
					id, err := http2ReadRequestHeaders(framer, "HEAD")
					if err != nil {
						return err
					}
					fields := []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-length", Value: "42"}}
					if i == 1 && hasTrailers {
						// Reuse the trailer entry to verify HPACK decoding.
						fields = append(fields, trailer)
					}
					block, err := encode(fields...)
					if err != nil {
						return err
					}
					if err = framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true,
						EndStream: completion == "headers", BlockFragment: block}); err != nil {
						return err
					}
					if completion != "headers" {
						time.Sleep(100 * time.Millisecond)
						if hasTrailers {
							block, err = encode(trailer)
							if err != nil {
								return err
							}
							fragmented := completion == "fragmented trailers"
							fragment := block
							if fragmented {
								fragment = block[:1]
							}
							if err = framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndStream: true,
								EndHeaders: !fragmented, BlockFragment: fragment}); err != nil {
								return err
							}
							if fragmented {
								time.Sleep(25 * time.Millisecond)
								if err = framer.WriteContinuation(id, true, block[1:]); err != nil {
									return err
								}
							}
						} else if err = framer.WriteData(id, true, nil); err != nil {
							return err
						}
					}
				}
				return nil
			}()
		}()
		output := s.Containers.Vpp.VppInstance.Vppctl("http client head http2 repeat 2 timeout 1 uri http://%s/test", listener.Addr().String())
		wireErr := <-done
		Log("HEAD reuse completion=%s output=%q wire_error=%v", completion, output, wireErr)
		if wireErr != nil || !strings.Contains(output, "2 request(s)") || strings.Contains(output, "transport closed") {
			failures = append(failures, "completion="+completion)
		}
	}
	AssertEmpty(failures, "HEAD replies must permit the next request without an internal error")
	AssertNil(listener.Close())
	http2ResponseTests(s, "head-end")
}

func Http2MethodsClientTest(s *Http2Suite) {
	address := net.JoinHostPort(s.HostAddr(), s.Ports.Port1)
	certificate, err := tls.LoadX509KeyPair("resources/cert/localhost.crt", "resources/cert/localhost.key")
	AssertNil(err)
	observed := make(chan string, 8)
	server := &http.Server{Handler: httpMethodsClientHandler(2, observed),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}}}
	AssertNil(http2.ConfigureServer(server, &http2.Server{}))
	listener, err := net.Listen("tcp", address)
	AssertNil(err)
	defer server.Close()
	go func() {
		defer GinkgoRecover()
		_ = server.ServeTLS(listener, "", "")
	}()
	httpMethodsClientRun(s.Containers.Vpp.VppInstance, address, "", observed)
}

func Http2PseudoHeadersTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	Log(vpp.Vppctl("http tps uri http://" + address + " no-zc"))
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(30 * time.Second)))
	_, err = conn.Write([]byte(http2.ClientPreface))
	AssertNil(err)
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	AssertNil(framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}))
	var encoded bytes.Buffer
	encoder := hpack.NewEncoder(&encoded)
	encode := func(fields []hpack.HeaderField) []byte {
		encoded.Reset()
		if len(fields) == 0 {
			return nil
		}
		for _, f := range fields {
			AssertNil(encoder.WriteField(f))
		}
		// Insert after any malformed pseudo-header. The next stream can reference it.
		AssertNil(encoder.WriteField(hpack.HeaderField{Name: "x-after-validation", Value: "dynamic-table-state"}))
		return append([]byte(nil), encoded.Bytes()...)
	}
	healthy := []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: address}, {Name: ":path", Value: "/test_file_64"}}
	id := uint32(1)
	var responses [6]int
	validRequests := 0
	for _, tc := range pseudoHeaderCases(address) {
		By(tc.name)
		fragmented := tc.name == "empty fragmented initial section"
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: encode(tc.fields), EndHeaders: !fragmented, EndStream: true}))
		if fragmented {
			AssertNil(framer.WriteContinuation(id, true, nil))
		}
		AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id + 2, BlockFragment: encode(healthy), EndHeaders: true, EndStream: true}))
		pending := map[uint32]bool{id: true, id + 2: true}
		status := map[uint32]string{}
		bodies := map[uint32]int{}
		resets := map[uint32]http2.ErrCode{}
		for len(pending) > 0 {
			frame, err := framer.ReadFrame()
			AssertNil(err)
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					AssertNil(framer.WriteSettingsAck())
				}
			case *http2.MetaHeadersFrame:
				for _, field := range f.Fields {
					if field.Name == ":status" {
						status[f.StreamID] = field.Value
					}
				}
				if f.StreamEnded() {
					delete(pending, f.StreamID)
				}
			case *http2.DataFrame:
				bodies[f.StreamID] += len(f.Data())
				if f.StreamEnded() {
					delete(pending, f.StreamID)
				}
			case *http2.RSTStreamFrame:
				resets[f.StreamID] = f.ErrCode
				delete(pending, f.StreamID)
			case *http2.GoAwayFrame:
				Fail(fmt.Sprintf("connection error while testing %s: %s", tc.name, f.ErrCode))
			}
		}
		if tc.status == 0 {
			AssertEqual(http2.ErrCodeProtocol, resets[id])
			AssertEqual("", status[id])
		} else {
			AssertEqual(strconv.Itoa(tc.status), status[id])
			responses[tc.status/100]++
			validRequests++
		}
		AssertEqual("200", status[id+2])
		AssertEqual(64, bodies[id+2])
		responses[2]++
		validRequests++
		id += 4
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(validRequests, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(validRequests, HttpStatTotal(stats, "responses sent"), stats)
	for class := 1; class <= 5; class++ {
		AssertEqual(responses[class], HttpStatTotal(stats, fmt.Sprintf("responses sent %dxx", class)), stats)
	}
}

func Http2ResponsePseudoHeadersTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	for _, tc := range pseudoResponseCases() {
		By(tc.name)
		listener, err := net.Listen("tcp", net.JoinHostPort(s.HostAddr(), s.Ports.Port1))
		AssertNil(err)
		AssertNil(listener.(*net.TCPListener).SetDeadline(time.Now().Add(defaultHttpTimeout)))
		done := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(done)
			conn, err := listener.Accept()
			AssertNil(err)
			defer conn.Close()
			AssertNil(conn.SetDeadline(time.Now().Add(5 * time.Second)))
			preface := make([]byte, len(http2.ClientPreface))
			_, err = io.ReadFull(conn, preface)
			AssertNil(err)
			framer := http2.NewFramer(conn, conn)
			AssertNil(framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 100}))
			var id uint32
			for id == 0 {
				frame, err := framer.ReadFrame()
				AssertNil(err)
				switch f := frame.(type) {
				case *http2.SettingsFrame:
					if !f.IsAck() {
						AssertNil(framer.WriteSettingsAck())
					}
				case *http2.HeadersFrame:
					id = f.StreamID
				}
			}
			AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: http2HeaderBlock(tc.fields...), EndHeaders: true, EndStream: true}))
			for {
				frame, err := framer.ReadFrame()
				AssertNil(err)
				switch f := frame.(type) {
				case *http2.RSTStreamFrame:
					AssertEqual(id, f.StreamID)
					AssertEqual(http2.ErrCodeProtocol, f.ErrCode)
					return
				case *http2.GoAwayFrame:
					Fail("malformed response must only reset its stream")
				}
			}
		}()
		output := vpp.Vppctl("http client http2 verbose timeout 1 uri http://" + listener.Addr().String() + "/")
		Log(output)
		<-done
		AssertNil(listener.Close())
	}
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(0, HttpStatTotal(stats, "connections protocol error"), stats)
	AssertEqual(0, HttpStatTotal(stats, "responses received"), stats)
}
