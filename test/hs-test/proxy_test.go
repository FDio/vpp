package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"golang.org/x/sys/unix"
)

func init() {
	RegisterVppProxySuite("VppProxySuiteBasic", VppProxyHttpGetTcpTest, VppProxyHttpGetTlsTest,
		VppProxyHttpPutTcpTest, VppProxyHttpPutTlsTest, VppConnectProxyGetTest, VppConnectProxyPutTest,
		VppHttpsConnectProxyGetTest, VppConnectProxyStressTest)
	RegisterVppProxySuite("VppProxySuiteHttp1", VppConnectProxyHttp1FinDrainTcpTest,
		VppHttpsConnectProxyHttp1FinDrainTcpTest, VppConnectProxyHttp1ClientFinDrainTcpTest,
		VppHttpsConnectProxyHttp1ClientEofDrainTest, VppConnectProxyHttp1CancelDrainTest,
		VppHttpsConnectProxyHttp1CancelDrainTest, VppConnectProxyHttp1CancelCleanupTest,
		VppConnectProxyHttp1EarlyDataTest, VppConnectProxyHttp1EarlyDataAndFinTest,
		VppHttpsConnectProxyHttp1EarlyDataTest, VppHttpsConnectProxyHttp1EarlyDataAndEofTest,
		VppConnectProxyHttp1EarlyRejectTest, VppConnectProxyHttp1ContentLengthTest)
	RegisterVppProxySuite("VppProxySuiteHttp2", VppH2ConnectProxyGetTest, VppH2ConnectProxyPutTest,
		VppConnectProxyHttp2CancelDrainTest, VppConnectProxyHttp2ResetAfterEndStreamTest,
		VppConnectProxyHttp2DataAfterEndStreamTest, VppConnectProxyHttp2CancelCleanupTest,
		VppConnectProxyHttp2CancelDrainTimeoutTest, VppConnectProxyHttp2EarlyDataTest,
		VppConnectProxyHttp2EarlyDataZeroBodyTest, VppConnectProxyHttp2EarlyDataAndFinTest,
		VppConnectProxyHttp2EarlyFinTest, VppConnectProxyHttp2EarlyRejectTest)
	RegisterVppProxySuite("VppProxySuiteHttp3", VppConnectProxyHttp3CancelDrainTest,
		VppConnectProxyHttp3StopSendingDrainTest, VppConnectProxyHttp3CancelCleanupTest,
		VppConnectProxyHttp3EarlyDataTest, VppConnectProxyHttp3EarlyDataAndFinTest,
		VppConnectProxyHttp3EarlyFinTest, VppConnectProxyHttp3EarlyRejectTest,
		VppConnectProxyHttp3CloseAfterShutdownTest)
	RegisterVppProxyMWTests(VppProxyHttpGetTcpMWTest, VppProxyHttpGetTcpStartupConfigMWTest, VppProxyHttpPutTcpMWTest, VppProxyTcpIperfMWTest,
		VppProxyUdpIperfMWTest, VppConnectProxyStressMWTest, VppConnectProxyConnectionFailedMWTest,
		VppConnectProxyHttp3StopSendingAfterFinMWTest)
	RegisterVppUdpProxyTests(VppProxyUdpTest, VppConnectUdpProxyTest, VppConnectUdpInvalidCapsuleTest,
		VppConnectUdpOversizedCapsuleTest, VppConnectUdpUnknownCapsuleTest, VppConnectUdpClientCloseTest,
		VppConnectUdpInvalidTargetTest, VppConnectUdpServerCloseTest,
		VppConnectUdpStressTest, VppConnectUdpHttp2LegacyHttpsTest, VppConnectUdpHttp2OversizedCapsuleTest,
		VppConnectUdpHttp3FragmentedCapsuleTest)
	RegisterVppUdpProxyMWTests(VppProxyUdpMigrationMWTest, VppConnectUdpStressMWTest)
	var finWait2Config Stanza
	finWait2Config.NewStanza("tcp").Append("finwait2-time 5").Close()
	SetVppUdpProxyTestStartupConfig(finWait2Config, VppConnectUdpServerCloseTest)
	var smallHttpFifo Stanza
	smallHttpFifo.NewStanza("http").Append("fifo-size 4k").Close()
	SetVppUdpProxyTestStartupConfig(smallHttpFifo, VppConnectUdpOversizedCapsuleTest)
	SetVppProxyTestStartupConfig(smallHttpFifo, VppConnectProxyHttp3EarlyRejectTest)
	RegisterEnvoyProxyTests(EnvoyHttpGetTcpTest, EnvoyHttpPutTcpTest)
	RegisterNginxProxyTests(NginxMirroringTest, MirrorMultiThreadTest)
	RegisterMasqueTests(VppConnectProxyClientDownloadUdpTest, VppConnectProxyClientUploadUdpTest, VppConnectProxyMemLeakTest,
		VppConnectProxyIperfTcpTest, VppConnectProxyIperfUdpTest,
		VppConnectProxyHttp2FullCloseTcpTest, VppConnectProxyHttp3FullCloseTcpTest)
	SetMasqueTestSetup(func(s *MasqueSuite) { setupMasqueFullCloseTcp(s) }, VppConnectProxyHttp2FullCloseTcpTest)
	SetMasqueTestSetup(func(s *MasqueSuite) { setupMasqueFullCloseTcp(s, "http3") }, VppConnectProxyHttp3FullCloseTcpTest)
	RegisterMasqueMWTcpTests(VppConnectProxyIperfTcpMWTest, VppConnectProxyClientUploadTcpMWTest,
		VppConnectProxyClientTargetUnreachableMWTest, VppConnectProxyClientDownloadTcpMWTest,
		VppConnectProxyClientServerClosedTcpMWTest)
	RegisterMasqueMWUdpTests(VppConnectProxyIperfUdpMWTest, VppConnectProxyClientUdpIdleMWTest,
		VppConnectProxyHttp3DownloadUdpMWTest, VppConnectProxyHttp3UploadUdpMWTest,
		VppConnectProxyHttp3IperfUdpMWTest)
	RegisterMasqueMWHttp3TcpTests(VppConnectProxyHttp3DownloadTcpMWTest, VppConnectProxyHttp3UploadTcpMWTest,
		VppConnectProxyHttp3IperfTcpMWTest, VppConnectProxyHttp3ServerClosedTcpMWTest,
		VppConnectProxyHttp3FinDrainTcpMWTest)
	RegisterMasqueMWControlTests(VppConnectProxyDraft03MWTest, VppConnectProxyClientStressMWTest,
		VppConnectProxyHttp3Draft03MWTest, VppConnectProxyHttp3TargetUnreachableMWTest,
		VppConnectProxyHttp3StressMWTest, VppConnectProxyHttp2FinDrainTcpMWTest,
		VppConnectProxyClientConnectTimeoutMWTest)

	var tcpConfig Stanza
	tcpConfig.NewStanza("tcp").Append("closewait-time 60").Append("timewait-time 5").Close()
	SetVppProxyTestStartupConfig(tcpConfig, VppConnectProxyHttp1FinDrainTcpTest, VppHttpsConnectProxyHttp1FinDrainTcpTest,
		VppConnectProxyHttp1ClientFinDrainTcpTest, VppHttpsConnectProxyHttp1ClientEofDrainTest,
		VppHttpsConnectProxyHttp1EarlyDataAndEofTest,
		VppConnectProxyHttp3CloseAfterShutdownTest)
	var h2ResetConfig Stanza
	h2ResetConfig.NewStanza("http").NewStanza("http2").Append("initial-window-size 327680").Close().Close()
	SetVppProxyTestStartupConfig(h2ResetConfig, VppConnectProxyHttp2CancelDrainTest,
		VppConnectProxyHttp2ResetAfterEndStreamTest, VppConnectProxyHttp2DataAfterEndStreamTest, VppConnectProxyHttp2CancelCleanupTest,
		VppConnectProxyHttp2CancelDrainTimeoutTest)
	var h2EarlyConfig Stanza
	h2EarlyConfig.NewStanza("http").NewStanza("http2").Append("initial-window-size 16384").Close().Close()
	SetVppProxyTestStartupConfig(h2EarlyConfig, VppConnectProxyHttp2EarlyDataTest,
		VppConnectProxyHttp2EarlyDataZeroBodyTest, VppConnectProxyHttp2EarlyFinTest)
	h2EarlyConfig.NewStanza("session").Append("enable").Append("use-app-socket-api").Close()
	SetVppProxyTestStartupConfig(h2EarlyConfig, VppConnectProxyHttp2EarlyDataAndFinTest, VppConnectProxyHttp2EarlyRejectTest)
	tcpConfig.NewStanza("session").Append("enable").Append("use-app-socket-api").Close()
	SetVppProxyTestStartupConfig(tcpConfig, VppConnectProxyHttp1EarlyDataAndFinTest)
	var accessLogConfig Stanza
	accessLogConfig.NewStanza("session").Append("enable").Append("use-app-socket-api").Close()
	SetVppProxyTestStartupConfig(accessLogConfig, VppConnectProxyHttp1EarlyRejectTest,
		VppConnectProxyHttp3EarlyDataAndFinTest, VppConnectProxyHttp3StopSendingDrainTest)
	SetVppUdpProxyTestStartupConfig(accessLogConfig, VppConnectUdpUnknownCapsuleTest,
		VppConnectUdpHttp2LegacyHttpsTest, VppConnectUdpHttp3FragmentedCapsuleTest)
}

func VppProxyHttpGetTcpMWTest(s *VppProxySuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	VppProxyHttpGetTcpTest(s)
}

func VppProxyHttpGetTcpStartupConfigMWTest(s *VppProxySuite) {
	// Configure TCP reverse proxy via startup config
	var proxyConfig Stanza
	proxyConfig.NewStanza("test-proxy").
		NewStanza("server").
		Append(fmt.Sprintf("listener tcp://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)).
		Append("action reverse-connect").
		Append(fmt.Sprintf("upstream tcp://%s:%d", s.ServerAddr(), s.Ports.Server)).
		Close().Close()

	Log("Generated startup config:")
	Log(proxyConfig.ToString())
	s.SetupTest(proxyConfig)
	s.SetupNginxServer()
	// Enable the proxy server that was configured via startup config
	output := s.Containers.VppProxy.VppInstance.Vppctl("test proxy server")
	Log("proxy enabled: " + output)
	AssertNotContains(output, "failed")
	output = s.Containers.VppProxy.VppInstance.Vppctl("sh session verbose")
	Log(output)
	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResource(uri)
}

func VppProxyTcpIperfMWTest(s *VppProxySuite) {
	vppProxyIperfMWTest(s, "tcp")
}

func VppProxyUdpIperfMWTest(s *VppProxySuite) {
	vppProxyIperfMWTest(s, "udp")
}

func vppProxyIperfMWTest(s *VppProxySuite, proto string) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.Containers.IperfC.Run()
	s.Containers.IperfS.Run()

	s.ConfigureVppProxy("tcp", s.Ports.Proxy)
	if proto == "udp" {
		s.ConfigureVppProxy("udp", s.Ports.Proxy)
		proto = "-u -b 10g"
	} else {
		proto = ""
	}

	cmd := fmt.Sprintf("iperf3 -4 -s --one-off -D -B %s -p %s --logfile %s",
		s.ServerAddr(), fmt.Sprint(s.Ports.Server), IperfLogFileName(s.Containers.IperfS))
	o, err := s.Containers.IperfS.Exec(true, cmd)

	AssertNil(err, o)
	cmd = fmt.Sprintf("iperf3 -c %s -P 4 -l 1460 -p %d -B %s %s",
		s.VppProxyAddr(), s.Ports.Proxy, s.ClientAddr(), proto)
	o, err = s.Containers.IperfC.Exec(true, cmd)

	fileLog, _ := s.Containers.IperfS.Exec(false, "cat "+IperfLogFileName(s.Containers.IperfS))
	Log("*** Server logs: \n%s\n***", fileLog)

	Log(o)
	AssertNil(err, o)
	result, err := ParseIperfText(o)
	AssertNil(err)
	AssertGreaterEqualUnlessASanOrCovBuild(result.BitrateMbps, 200, "Iperf bitrate below threshold")
}

func VppProxyHttpGetTcpTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("tcp", s.Ports.Proxy)
	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResource(uri)
}

func VppProxyHttpGetTlsTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("tls", s.Ports.Proxy)
	uri := fmt.Sprintf("https://%s:%d/httpTestFile", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResource(uri)
}

func VppProxyHttpPutTcpMWTest(s *VppProxySuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	VppProxyHttpPutTcpTest(s)
}

func VppProxyHttpPutTcpTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("tcp", s.Ports.Proxy)
	uri := fmt.Sprintf("http://%s:%d/upload/testFile", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlUploadResource(uri, CurlContainerTestFile)
}

func VppProxyHttpPutTlsTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("tls", s.Ports.Proxy)
	uri := fmt.Sprintf("https://%s:%d/upload/testFile", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlUploadResource(uri, CurlContainerTestFile)
}

func EnvoyHttpGetTcpTest(s *EnvoyProxySuite) {
	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResource(uri)
}

func EnvoyHttpPutTcpTest(s *EnvoyProxySuite) {
	uri := fmt.Sprintf("http://%s:%d/upload/testFile", s.ProxyAddr(), s.Ports.Proxy)
	s.CurlUploadResource(uri, CurlContainerTestFile)
}

func MirrorMultiThreadTest(s *NginxProxySuite) {
	nginxMirroring(s, true)
}

func NginxMirroringTest(s *NginxProxySuite) {
	nginxMirroring(s, false)
}

func nginxMirroring(s *NginxProxySuite, multiThreadWorkers bool) {
	vpp := s.Containers.Vpp.VppInstance

	s.AddVclConfig(s.Containers.NginxProxy, multiThreadWorkers)
	s.CreateNginxProxyConfig(s.Containers.NginxProxy, multiThreadWorkers)
	AssertNil(s.Containers.NginxProxy.Start())
	vpp.WaitForApp("nginx-", 5)
	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResource(uri)
}

func VppConnectProxyGetTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("http", s.Ports.Proxy)

	targetUri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ServerAddr(), s.Ports.Server)
	proxyUri := fmt.Sprintf("http://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResourceViaTunnel(targetUri, proxyUri)
}

func VppHttpsConnectProxyGetTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("https", s.Ports.Proxy)

	targetUri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ServerAddr(), s.Ports.Server)
	proxyUri := fmt.Sprintf("https://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	s.CurlDownloadResourceViaTunnel(targetUri, proxyUri)
}

func VppH2ConnectProxyGetTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("https", s.Ports.Proxy)

	targetUri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ServerAddr(), s.Ports.Server)
	proxyUri := fmt.Sprintf("https://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	_, log := s.CurlDownloadResourceViaTunnel(targetUri, proxyUri, "--proxy-http2")
	// ALPN result check
	AssertContains(log, "CONNECT: 'h2' negotiated")
}

func VppConnectProxyConnectionFailedMWTest(s *VppProxySuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.SetupNginxServer()
	s.ConfigureVppProxy("http", s.Ports.Proxy)

	targetUri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ServerAddr(), s.Ports.Server+1)
	proxyUri := fmt.Sprintf("http://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	_, log := s.CurlRequestViaTunnel(targetUri, proxyUri)
	AssertContains(log, "HTTP/1.1 502 Bad Gateway")
}

func VppConnectProxyPutTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("http", s.Ports.Proxy)

	proxyUri := fmt.Sprintf("http://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s:%d/upload/testFile", s.ServerAddr(), s.Ports.Server)
	s.CurlUploadResourceViaTunnel(targetUri, proxyUri, CurlContainerTestFile)
}

func VppH2ConnectProxyPutTest(s *VppProxySuite) {
	s.SetupNginxServer()
	s.ConfigureVppProxy("https", s.Ports.Proxy)

	proxyUri := fmt.Sprintf("https://%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s:%d/upload/testFile", s.ServerAddr(), s.Ports.Server)
	_, log := s.CurlUploadResourceViaTunnel(targetUri, proxyUri, CurlContainerTestFile, "--proxy-http2")
	// ALPN result check
	AssertContains(log, "CONNECT: 'h2' negotiated")
}

type http2EarlyConnectInput struct {
	data              bool
	endStream         bool
	reject            bool
	zeroContentLength bool
	accessLog         bool
}

func VppConnectProxyHttp2EarlyDataTest(s *VppProxySuite) {
	vppConnectProxyHttp2EarlyInput(s, http2EarlyConnectInput{data: true})
}

func VppConnectProxyHttp2EarlyDataZeroBodyTest(s *VppProxySuite) {
	vppConnectProxyHttp2EarlyInput(s, http2EarlyConnectInput{data: true, zeroContentLength: true})
}

func VppConnectProxyHttp2EarlyDataAndFinTest(s *VppProxySuite) {
	vppConnectProxyHttp2EarlyInput(s, http2EarlyConnectInput{data: true, endStream: true, accessLog: true})
}

func VppConnectProxyHttp2EarlyFinTest(s *VppProxySuite) {
	vppConnectProxyHttp2EarlyInput(s, http2EarlyConnectInput{endStream: true})
}

func VppConnectProxyHttp2EarlyRejectTest(s *VppProxySuite) {
	vppConnectProxyHttp2EarlyInput(s, http2EarlyConnectInput{data: true, reject: true, accessLog: true})
}

func vppConnectProxyHttp2EarlyInput(s *VppProxySuite, input http2EarlyConnectInput) {
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	var logPath, options string
	if input.accessLog {
		logPath = startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
		options = " access-log"
	}
	AssertEmpty(vpp.Vppctl("test proxy server server-uri https://%s%s", proxyAddr, options))
	if input.accessLog && !input.reject {
		// Keep another parent session open so the proxy context index and
		// listener configuration index differ for the tunnel below.
		raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
		AssertNil(err)
		defer raw.Close()
		http2RxHandshake(tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}))
	}

	targetAddr, err := net.ResolveTCPAddr("tcp4", net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server)))
	AssertNil(err)
	listener, err := net.ListenTCP("tcp4", targetAddr)
	AssertNil(err)
	defer listener.Close()
	unblock := BlockInterfaceEgress(s.Interfaces.Server.Host.Name())
	defer unblock()

	if input.reject {
		AssertNil(listener.Close())
	}
	raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	peer := http2RxHandshake(conn)
	AssertEqual("h2", conn.ConnectionState().NegotiatedProtocol)
	AssertEqual(int64(16384), peer.initialWindow)
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: targetAddr.String()},
	}
	if input.zeroContentLength {
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: "0"})
	}
	AssertNil(peer.headers(1, fields, false, false))

	var payload []byte
	if input.data {
		const padding = 13
		first := bytes.Repeat([]byte("a"), int(peer.initialWindow)/2)
		second := bytes.Repeat([]byte("b"), int(peer.initialWindow)-len(first)-padding-1)
		AssertNil(peer.data(1, first, false, padding))
		AssertNil(peer.data(1, second, input.endStream, 0))
		payload = append(first, second...)
	} else {
		AssertNil(peer.data(1, nil, input.endStream, 0))
	}
	wantWindow := peer.streams[1]
	AssertNil(peer.headers(3, http2RxRequest(proxyAddr, "GET"), true, false))
	_, status, err := peer.response(3)
	AssertNil(err, "a sibling stream must complete while CONNECT is pending")
	AssertEqual("400", status)
	AssertEqual(wantWindow, peer.streams[1], "the pending tunnel must receive no stream credit")
	Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, timeout, 100*time.Millisecond).
		Should(WithTransform(func(output string) string {
			_, stream, _ := strings.Cut(output, "[H2] stream_id 1 ")
			stream, _, _ = strings.Cut(stream, "\n[")
			return stream
		}, And(ContainSubstring(fmt.Sprintf("our_wnd %d ", wantWindow)), ContainSubstring("Rx fifo: cursize 0 "))),
			"VPP must consume the frames without publishing the early payload")
	unblock()

	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	if input.reject {
		AssertEqual(int64(0), wantWindow, "the client has exhausted the CONNECT stream window")
		_, status, err := peer.response(1)
		AssertNil(err)
		AssertEqual("502", status)
		AssertNil(peer.expectReset(1, http2.ErrCodeNo), "the completed rejection must cancel the upload")
		AssertNil(peer.headers(5, http2RxRequest(proxyAddr, "GET"), true, false))
		_, status, err = peer.response(5)
		AssertNil(err, "rejecting CONNECT must leave the connection usable")
		AssertEqual("400", status)
		if input.accessLog {
			record := awaitHttpAccessLogRecords(logPath, 3)[1]
			checkHttpAccessLogRecord(record, raw.LocalAddr().(*net.TCPAddr).AddrPort(), 1,
				"HTTP/2", http.MethodConnect, targetAddr.String(), http.StatusBadGateway, "completed")
			checkHttpAccessLogBodyBytes(record, 0, 0)
		}
		return
	}
	for {
		frame, err := peer.framer.ReadFrame()
		AssertNil(err)
		if headers, ok := frame.(*http2.MetaHeadersFrame); ok {
			AssertEqual(uint32(1), headers.StreamID)
			AssertEqual("200", headers.PseudoValue("status"))
			AssertEqual(false, headers.StreamEnded())
			break
		}
		_, err = peer.control(frame)
		AssertNil(err)
	}
	AssertNil(listener.SetDeadline(time.Now().Add(timeout)))
	backend, err := listener.AcceptTCP()
	AssertNil(err)
	defer backend.Close()
	if !input.endStream {
		AssertNil(backend.SetReadDeadline(time.Now().Add(timeout)))
		got := make([]byte, len(payload))
		_, err := io.ReadFull(backend, got)
		AssertNil(err, "the backend must receive early DATA without another client write")
		AssertEqual(payload, got)
		payload = []byte("after acceptance")
		AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
		AssertNil(peer.data(1, payload, true, 0), "stream credit must resume after acceptance")
	}
	AssertNil(backend.SetReadDeadline(time.Now().Add(timeout)))
	got, err := io.ReadAll(io.LimitReader(backend, int64(len(payload)+1)))
	AssertNil(err, "the backend must receive EOF after the payload")
	AssertEqual(string(payload), string(got))
	if input.accessLog {
		sendConnectAccessLogReply(backend, timeout)
		AssertNil(conn.SetReadDeadline(time.Now().Add(timeout)))
		reply, _, err := http2TxReadBody(peer, 1, 65535, false)
		AssertNil(err)
		AssertEqual(connectAccessLogReply, string(reply))
		record := awaitHttpAccessLogRecords(logPath, 2)[1]
		checkHttpAccessLogRecord(record, raw.LocalAddr().(*net.TCPAddr).AddrPort(), 1,
			"HTTP/2", http.MethodConnect, targetAddr.String(), http.StatusOK, "completed")
		checkHttpAccessLogBodyBytes(record, len(payload), len(connectAccessLogReply))
	}
	if input.endStream && !input.data {
		// The empty early FIN left stream credit available even after acceptance.
		AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
		AssertNil(peer.data(1, []byte("after FIN"), false, 0))
		AssertNil(peer.expectReset(1, http2.ErrCodeStreamClosed), "DATA after early FIN must reset the tunnel")
		AssertNil(peer.headers(5, http2RxRequest(proxyAddr, "GET"), true, false))
		_, status, err := peer.response(5)
		AssertNil(err)
		AssertEqual("400", status)
	}
}

func VppConnectProxyHttp2CancelDrainTest(s *VppProxySuite) {
	vppConnectProxyHttp2Reset(s, http2.ErrCodeCancel, proxyPeerReset, proxyResetBackendDrain)
}

func VppConnectProxyHttp2ResetAfterEndStreamTest(s *VppProxySuite) {
	vppConnectProxyHttp2Reset(s, http2.ErrCodeConnect, proxyPeerResetAfterFin, proxyResetBackendDrain)
}

func VppConnectProxyHttp2DataAfterEndStreamTest(s *VppProxySuite) {
	vppConnectProxyHttp2Reset(s, http2.ErrCodeStreamClosed, proxyPeerDataAfterFin, proxyResetBackendDrain)
}

func VppConnectProxyHttp2CancelCleanupTest(s *VppProxySuite) {
	vppConnectProxyHttp2Reset(s, http2.ErrCodeInternal, proxyPeerReset, proxyResetBackendClose)
}

func VppConnectProxyHttp2CancelDrainTimeoutTest(s *VppProxySuite) {
	vppConnectProxyHttp2Reset(s, http2.ErrCodeCancel, proxyPeerReset, proxyResetBackendStall)
}

func proxyActiveFifos(vpp *VppInstance) int {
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

type proxyResetBackendAction int

const (
	proxyResetBackendDrain proxyResetBackendAction = iota
	proxyResetBackendClose
	proxyResetBackendStall
)

type proxyPeerFrameSequence int

const (
	proxyPeerReset proxyPeerFrameSequence = iota
	proxyPeerResetAfterFin
	proxyPeerDataAfterFin
)

func connectProxyResetPayload() []byte {
	// Fit the advertised HTTP/2 window and exceed the blocked TCP receive window.
	payload := make([]byte, 256<<10)
	rand.New(rand.NewSource(1)).Read(payload)
	return payload
}

func runConnectProxyResetBackend(targetAddr string, timeout time.Duration, payload []byte, action proxyResetBackendAction) (
	backendReady <-chan struct{}, releaseBackend chan<- struct{}, serverDone <-chan error, stopServer func(),
) {
	ready, release := make(chan struct{}), make(chan struct{})
	serverDone, serverReady, stopServer := runFinDrainTcpServer(targetAddr, timeout, func(ctx context.Context, conn *net.TCPConn) error {
		if err := conn.SetReadBuffer(16 << 10); err != nil {
			return err
		}
		close(ready)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		switch action {
		case proxyResetBackendClose:
			return conn.SetLinger(0)
		case proxyResetBackendDrain:
			if err := conn.SetReadBuffer(1 << 20); err != nil {
				return err
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		got, err := io.ReadAll(conn)
		if action == proxyResetBackendStall {
			if len(got) >= len(payload) || !bytes.HasPrefix(payload, got) {
				return fmt.Errorf("stalled backend received %d bytes, expected a prefix shorter than %d bytes", len(got), len(payload))
			}
		} else if !bytes.Equal(payload, got) {
			return fmt.Errorf("backend received %d bytes, expected %d in order (read error %v)", len(got), len(payload), err)
		}
		if !errors.Is(err, syscall.ECONNRESET) {
			return fmt.Errorf("backend read ended with %v, expected a TCP reset", err)
		}
		return nil
	})
	<-serverReady
	return ready, release, serverDone, stopServer
}

func connectProxyBackendEstablished(targetAddr string) string {
	return `(?m)^\[[0-9]+:[0-9]+\]\[T\][^\r\n]*->` + regexp.QuoteMeta(targetAddr) + `[ \t]+ESTABLISHED`
}

const connectProxyBackendUploadDetails = `\r?\n[^\r\n]*\r?\n[ \t]+snd_una ([0-9]+)[^\r\n]*\r?\n(?:[ \t][^\r\n]*\r?\n|\r?\n)*?[ \t]+Tx fifo: cursize `

func waitForConnectProxyAcceptedUpload(vpp *VppInstance, backend string, size int, timeout time.Duration) {
	// The backend ACK position includes its SYN. The remaining accepted bytes
	// are still in the backend TX FIFO, which is also the HTTP app RX FIFO.
	backendUpload := regexp.MustCompile(backend + connectProxyBackendUploadDetails + `([0-9]+) `)
	EventuallyWithOffset(1, func() int {
		match := backendUpload.FindStringSubmatch(vpp.Vppctl("show session verbose 2"))
		if len(match) == 0 || match[2] == "0" {
			return 0
		}
		acked, err := strconv.Atoi(match[1])
		AssertNil(err)
		queued, err := strconv.Atoi(match[2])
		AssertNil(err)
		return acked - 1 + queued
	}, timeout, 100*time.Millisecond).Should(Equal(size), "HTTP must accept the full upload before reset with data still queued")
}

func vppConnectProxyHttp2Reset(s *VppProxySuite, code http2.ErrCode, sequence proxyPeerFrameSequence, action proxyResetBackendAction) {
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	Log(vpp.Vppctl("test proxy server fifo-size 512k max-fifo-size 512k server-uri https://%s", proxyAddr))
	sessionBaseline, fifoBaseline := vpp.Vppctl("show session"), proxyActiveFifos(vpp)

	payload := connectProxyResetPayload()
	backendReady, releaseBackend, serverDone, stopServer := runConnectProxyResetBackend(targetAddr, timeout, payload, action)
	defer stopServer()

	raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	defer raw.Close()
	tcp := raw.(*net.TCPConn)
	AssertNil(tcp.SetLinger(0))
	conn := tls.Client(tcp, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	peer := http2RxHandshake(conn)
	AssertEqual("h2", conn.ConnectionState().NegotiatedProtocol)
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	AssertNil(peer.headers(1, []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: targetAddr},
	}, false, false))
	for {
		frame, err := peer.framer.ReadFrame()
		AssertNil(err)
		if headers, ok := frame.(*http2.MetaHeadersFrame); ok {
			AssertEqual(uint32(1), headers.StreamID)
			AssertEqual("200", headers.PseudoValue("status"))
			AssertEqual(false, headers.StreamEnded())
			break
		}
		_, err = peer.control(frame)
		AssertNil(err)
	}
	select {
	case <-backendReady:
	case err := <-serverDone:
		AssertFail(fmt.Sprintf("TCP backend setup failed: %v", err))
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP backend")
	}
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	AssertNil(peer.data(1, payload, false, 0))
	backend := connectProxyBackendEstablished(targetAddr)
	waitForConnectProxyAcceptedUpload(vpp, backend, len(payload), timeout)

	tunnel := `(?m)\[H2\] stream_id 1[ \t]`
	queuedUpload := backend + `[ \t]+[0-9]+[ \t]+[1-9][0-9]*[ \t]*\r?$`
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	if sequence != proxyPeerReset {
		// Put both frames in one TLS write so the first END_STREAM queues its
		// half-close notification before the reset can supersede it.
		var batch bytes.Buffer
		writer := http2.NewFramer(&batch, nil)
		AssertNil(writer.WriteData(1, true, nil))
		if sequence == proxyPeerDataAfterFin {
			AssertNil(writer.WriteData(1, false, []byte("late DATA")))
		} else {
			AssertNil(writer.WriteRSTStream(1, code))
		}
		_, err := conn.Write(batch.Bytes())
		AssertNil(err)
	} else {
		AssertNil(peer.framer.WriteRSTStream(1, code))
	}
	if sequence == proxyPeerDataAfterFin {
		AssertNil(peer.expectReset(1, code))
	}
	Eventually(func() string { return vpp.Vppctl("show session verbose 1") }, timeout, 100*time.Millisecond).
		Should(And(Not(MatchRegexp(tunnel)), MatchRegexp(queuedUpload)), "the HTTP/2 stream must retire while the backend still has queued bytes")

	if action == proxyResetBackendStall {
		// Keep the backend socket open without reading until VPP releases the
		// stalled connection. Only then read the buffered data and reset.
		backend := `(?m)\[T\][^\n]*->` + regexp.QuoteMeta(targetAddr) + `[ \t]`
		Eventually(func() string { return vpp.Vppctl("show session verbose 1") }, timeout, 100*time.Millisecond).
			Should(And(Not(ContainSubstring("Verbose output suppressed")), Not(MatchRegexp(backend))),
				"the proxy must reset the stalled backend while it still isn't reading")
	}
	close(releaseBackend)
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP backend result")
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP backend result")
	}
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	AssertNil(peer.headers(3, http2RxRequest(proxyAddr, "GET"), true, false))
	_, status, err := peer.response(3)
	AssertNil(err, "a sibling stream must still work")
	AssertEqual("400", status)
	AssertNil(raw.Close())
	Eventually(func() string { return vpp.Vppctl("show session") }, timeout, 100*time.Millisecond).
		Should(Equal(sessionBaseline), "only the original listeners should remain")
	Eventually(func() int { return proxyActiveFifos(vpp) }, timeout, 100*time.Millisecond).
		Should(Equal(fifoBaseline), "all tunnel FIFOs must be released")
}

func vppConnectProxyStressLoad(s *VppProxySuite, proxyPort string) {
	var (
		connectError, timeout, readError, writeError, invalidData, total atomic.Uint32
		wg                                                               sync.WaitGroup
	)
	stop := make(chan struct{})
	targetUri := fmt.Sprintf("%s:%d", s.ServerAddr(), s.Ports.Server)
	Log("Running 30s test @ " + targetUri)

	for range 1000 {
		wg.Add(1)
		go func() {
			var tot, timed, re, we uint32
			defer wg.Done()
			defer func() {
				total.Add(tot)
				timeout.Add(timed)
				readError.Add(re)
				writeError.Add(we)
			}()
		connRestart:
			conn, err := net.DialTimeout("tcp", s.VppProxyAddr()+":"+proxyPort, time.Second*10)
			if err != nil {
				connectError.Add(1)
				return
			}
			defer conn.Close()

			conn.SetDeadline(time.Now().Add(time.Second * 5))

			var b bytes.Buffer
			fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\n", targetUri)
			fmt.Fprintf(&b, "Host: %s\r\n", s.ServerAddr())
			fmt.Fprintf(&b, "User-Agent: hs-test\r\n")
			io.WriteString(&b, "\r\n")
			_, err = conn.Write(b.Bytes())
			if err != nil {
				connectError.Add(1)
				return
			}
			r := bufio.NewReader(conn)
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				connectError.Add(1)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				connectError.Add(1)
				return
			}

			req := make([]byte, 64)
			rand.Read(req)

			for {
				select {
				default:
					conn.SetDeadline(time.Now().Add(time.Second * 5))
					tot += 1
					_, e := conn.Write(req)
					if e != nil {
						if errors.Is(e, os.ErrDeadlineExceeded) {
							timed += 1
						} else {
							we += 1
						}
						continue
					}
					reply := make([]byte, 1024)
					n, e := conn.Read(reply)
					if e != nil {
						if errors.Is(e, os.ErrDeadlineExceeded) {
							timed += 1
						} else {
							re += 1
						}
						conn.Close()
						goto connRestart
					}
					if !bytes.Equal(req, reply[:n]) {
						invalidData.Add(1)
						conn.Close()
						goto connRestart
					}
				case <-stop:
					return
				}
			}

		}()
	}
	for range 30 {
		GinkgoWriter.Print(".")
		time.Sleep(time.Second)
	}
	GinkgoWriter.Print("\n")
	close(stop) // tell clients to stop
	wg.Wait()   // wait until clients finish
	successRatio := (float64(total.Load()-(timeout.Load()+readError.Load()+writeError.Load()+invalidData.Load())) / float64(total.Load())) * 100.0
	summary := fmt.Sprintf("1000 connections %d requests in 30s", total.Load())
	report := fmt.Sprintf("Requests/sec: %d\n", total.Load()/30)
	report += fmt.Sprintf("Errors: timeout %d, read %d, write %d, invalid data received %d, connection %d\n", timeout.Load(), readError.Load(), writeError.Load(), invalidData.Load(), connectError.Load())
	report += fmt.Sprintf("Successes ratio: %.2f%%\n", successRatio)
	AddReportEntry(summary, report)
	AssertGreaterEqual(successRatio, 90.0)
}

func VppConnectProxyStressTest(s *VppProxySuite) {
	remoteServerConn := StartTcpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	s.ConfigureVppProxy("http", s.Ports.Proxy)

	// no goVPP less noise
	s.Containers.VppProxy.VppInstance.Disconnect()

	vppConnectProxyStressLoad(s, strconv.Itoa(int(s.Ports.Proxy)))
}

func VppConnectProxyStressMWTest(s *VppProxySuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	remoteServerConn := StartTcpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance

	s.ConfigureVppProxy("http", s.Ports.Proxy)

	// no goVPP less noise
	vppProxy.Disconnect()

	vppConnectProxyStressLoad(s, strconv.Itoa(int(s.Ports.Proxy)))
}

func VppProxyUdpTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri udp://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	cmd += fmt.Sprintf(" client-uri udp://%s/%d", s.ServerAddr(), s.Ports.Server)
	Log(vppProxy.Vppctl(cmd))

	b := make([]byte, 1500)
	n, err := s.ClientSendReceive([]byte("hello"), b)
	AssertNil(err, fmt.Sprint(err))
	AssertEqual([]byte("hello"), b[:n])
}

func VppProxyUdpMigrationMWTest(s *VppUdpProxySuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri udp://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	cmd += fmt.Sprintf(" client-uri udp://%s/%d", s.ServerAddr(), s.Ports.Server)
	Log(vppProxy.Vppctl(cmd))

	b := make([]byte, 1500)

	n, err := s.ClientSendReceive([]byte("hello"), b)
	AssertNil(err, fmt.Sprint(err))
	AssertEqual([]byte("hello"), b[:n])

	n, err = s.ClientSendReceive([]byte("world"), b)
	AssertNil(err, fmt.Sprint(err))
	AssertEqual([]byte("world"), b[:n])

	Log(s.Containers.VppProxy.VppInstance.Vppctl("show session verbose 2"))
}

func VppConnectUdpProxyTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s:%d/.well-known/masque/udp/%s/%d/", s.VppProxyAddr(), s.Ports.Proxy, s.ServerAddr(), s.Ports.Server)
	conn, err := net.DialTimeout("tcp", proxyAddress, s.MaxTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(s.MaxTimeout)))
	headers := fmt.Sprintf("Host: %s\r\nConnection: Upgrade\r\ncoNNection: keep-alive,", proxyAddress)
	// Put the close token across the parser's 256-byte header lookahead boundary.
	padding := strings.Repeat(" ", 256-len(headers)-len("Cl"))
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\n%s%sClOsE\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
		targetUri, headers, padding)
	AssertNil(err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusBadRequest)
	AssertNil(resp.Body.Close())
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err, "the proxy must close after rejecting the upgrade")

	c := s.NewConnectUdpClient(s.MaxTimeout, true)
	err = c.Dial(proxyAddress, targetUri, "keep-alive, Upgrade")
	AssertNil(err, fmt.Sprint(err))
	defer c.Close()

	data := []byte("hello")

	err = c.WriteDgramCapsule(data)
	AssertNil(err, fmt.Sprint(err))
	payload, err := c.ReadDgramCapsule()
	AssertNil(err, fmt.Sprint(err))
	AssertEqual(data, payload)
}

func VppConnectUdpHttp2LegacyHttpsTest(s *VppUdpProxySuite) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.ServerAddr()), Port: s.Ports.Server})
	AssertNil(err)
	defer backend.Close()

	proxy := net.JoinHostPort(s.VppProxyAddr(), strconv.Itoa(s.Ports.Proxy))
	disabledProxy := net.JoinHostPort(s.VppProxyAddr(), s.GeneratePort())
	vpp := s.Containers.VppProxy.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
	AssertEmpty(vpp.Vppctl("test proxy server enable-masque-draft-03 fifo-size 512k server-uri https://%s access-log", proxy))
	AssertEmpty(vpp.Vppctl("test proxy server fifo-size 512k server-uri https://%s access-log", disabledProxy))

	connect := func(addr string) *http2RxPeer {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: defaultHttpTimeout}, "tcp", addr,
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		AssertNil(err)
		DeferCleanup(conn.Close)
		AssertEqual("h2", conn.ConnectionState().NegotiatedProtocol)
		return http2RxHandshake(conn)
	}
	readFrame := func(peer *http2RxPeer) http2.Frame {
		for {
			f, err := peer.framer.ReadFrame()
			AssertNil(err)
			handled, err := peer.control(f)
			AssertNil(err)
			if !handled {
				return f
			}
		}
	}

	// A 66-byte DNS A query with the transaction ID and prefix from the report.
	query := []byte{0x49, 0x76, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	query = append(query, "\x24abcdefghijklmnopqrstuvwxyz0123456789\x07example\x03com\x00\x00\x01\x00\x01"...)
	draftQuery := bytes.Clone(query)
	draftQuery[0] = 0
	reply := bytes.Clone(query)
	reply[0], reply[2], reply[3] = 0, 0x81, 0x80

	rfcPrefix := []byte{0x00, 0x40, 0x43, 0x00}
	draftPrefix := []byte{0x00, 0x40, 0x42}
	legacyHeaders := func(scheme string) []hpack.HeaderField {
		return []hpack.HeaderField{
			{Name: ":method", Value: "CONNECT-UDP"},
			{Name: ":scheme", Value: scheme},
			{Name: ":authority", Value: backend.LocalAddr().String()},
			{Name: ":path", Value: "/"},
		}
	}
	masquePath := fmt.Sprintf("/.well-known/masque/udp/%s/%d/", s.ServerAddr(), s.Ports.Server)
	extendedHeaders := []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: proxy},
		{Name: ":path", Value: masquePath + "?key=value"},
		{Name: ":protocol", Value: "connect-udp"},
		{Name: "capsule-protocol", Value: "?1"},
	}
	tests := []struct {
		name    string
		headers []hpack.HeaderField
		prefix  []byte
		query   []byte
		format  string
		target  string
	}{
		{"legacy HTTPS", legacyHeaders("https"), rfcPrefix, query, "rfc9297", backend.LocalAddr().String()},
		{"draft-03", legacyHeaders("masque"), draftPrefix, draftQuery, "draft03", backend.LocalAddr().String()},
		{"extended CONNECT", extendedHeaders, rfcPrefix, query, "rfc9297", masquePath},
	}

	peer := connect(proxy)
	for i, tc := range tests {
		By("establishing " + tc.name)
		id := uint32(2*i + 1)
		AssertNil(peer.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		if i == 0 {
			// Deliver HEADERS and DATA together to exercise unpublished UDP staging.
			var frames bytes.Buffer
			framer := http2.NewFramer(&frames, nil)
			AssertNil(framer.WriteHeaders(http2.HeadersFrameParam{
				StreamID: id, BlockFragment: http2HeaderBlock(tc.headers...), EndHeaders: true,
			}))
			capsule := append(bytes.Clone(tc.prefix), tc.query...)
			AssertNil(framer.WriteData(id, false, capsule))
			peer.streams[id] = peer.initialWindow - int64(len(capsule))
			peer.window -= int64(len(capsule))
			_, err := peer.conn.Write(frames.Bytes())
			AssertNil(err)
		} else {
			AssertNil(peer.headers(id, tc.headers, false, false))
		}
		frame := readFrame(peer)
		Expect(frame).To(BeAssignableToTypeOf(&http2.MetaHeadersFrame{}))
		headers := frame.(*http2.MetaHeadersFrame)
		AssertEqual(id, headers.StreamID)
		AssertEqual("200", headers.PseudoValue("status"))
		AssertEqual(false, headers.StreamEnded())
		Expect(headers.RegularFields()).To(ContainElement(hpack.HeaderField{Name: "capsule-protocol", Value: "?1"}))
	}
	for i, tc := range tests {
		By("exchanging UDP bytes over " + tc.name)
		id := uint32(2*i + 1)
		AssertNil(peer.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		if i != 0 {
			AssertNil(peer.data(id, append(bytes.Clone(tc.prefix), tc.query...), false, 0))
		}
		AssertNil(backend.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		var buf [512]byte
		n, from, err := backend.ReadFromUDP(buf[:])
		AssertNil(err)
		AssertEqual(tc.query, buf[:n])
		n, err = backend.WriteToUDP(reply, from)
		AssertNil(err)
		AssertEqual(len(reply), n)

		want := append(bytes.Clone(tc.prefix), reply...)
		var got []byte
		AssertNil(peer.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		for len(got) < len(want) {
			frame := readFrame(peer)
			Expect(frame).To(BeAssignableToTypeOf(&http2.DataFrame{}))
			data := frame.(*http2.DataFrame)
			AssertEqual(id, data.StreamID)
			AssertEqual(false, data.StreamEnded())
			got = append(got, data.Data()...)
			AssertEqual(want[:min(len(got), len(want))], got)
		}
		AssertNil(peer.data(id, nil, true, 0))
		frame := readFrame(peer)
		Expect(frame).To(BeAssignableToTypeOf(&http2.DataFrame{}))
		end := frame.(*http2.DataFrame)
		AssertEqual(id, end.StreamID)
		AssertEqual(true, end.StreamEnded())
		record := checkHttpAccessLogCapsuleFormat(awaitHttpAccessLogRecords(logPath, i+1)[i], tc.format)
		checkHttpAccessLogRecord(record, peer.conn.LocalAddr().(*net.TCPAddr).AddrPort(), uint64(id),
			"HTTP/2", tc.headers[0].Value, tc.target, http.StatusOK, "completed")
		checkHttpAccessLogBodyBytes(record, len(tc.query), len(reply))
	}

	By("rejecting the legacy method when the listener flag is disabled")
	peer = connect(disabledProxy)
	AssertNil(peer.headers(1, legacyHeaders("https"), false, false))
	frame := readFrame(peer)
	Expect(frame).To(BeAssignableToTypeOf(&http2.MetaHeadersFrame{}))
	headers := frame.(*http2.MetaHeadersFrame)
	AssertEqual(uint32(1), headers.StreamID)
	AssertEqual("501", headers.PseudoValue("status"))
	AssertEqual(true, headers.StreamEnded())
	record := awaitHttpAccessLogRecords(logPath, 4)[3]
	checkHttpAccessLogRecord(record, peer.conn.LocalAddr().(*net.TCPAddr).AddrPort(), 1,
		"HTTP/2", "CONNECT-UDP", backend.LocalAddr().String(), http.StatusNotImplemented, "completed")
	checkHttpAccessLogBodyBytes(record, 0, 0)
}

func VppConnectUdpServerCloseTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	vppProxy.Disconnect()
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))
	baseline := vppProxy.Vppctl("show session")

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s:%d/.well-known/masque/udp/%s/%d/", s.VppProxyAddr(), s.Ports.Proxy, s.ServerAddr(), s.Ports.Server)
	c := s.NewConnectUdpClient(s.MaxTimeout, true)
	err := c.Dial(proxyAddress, targetUri)
	AssertNil(err, fmt.Sprint(err))
	defer c.Close()

	err = remoteServerConn.Close()
	AssertNil(err, fmt.Sprint(err))

	data := []byte("hello")
	err = c.WriteDgramCapsule(data)
	AssertNil(err, fmt.Sprint(err))

	AssertNil(c.Conn.SetReadDeadline(time.Now().Add(10 * time.Second)))
	var b [1]byte
	_, err = c.Conn.Read(b[:])
	AssertMatchError(err, io.EOF, "proxy must close the tunnel after the target closes")

	// Keep the client socket open so the proxy must expire FIN_WAIT_2.
	Eventually(func() string {
		return vppProxy.Vppctl("show session")
	}, 15*time.Second, 200*time.Millisecond).Should(Equal(baseline), "TCP, HTTP, and UDP sessions must be freed")
	AssertContains(vppProxy.Vppctl("show tcp stats"), " 1 timeout fin-wait-2")
}

func VppConnectUdpInvalidTargetTest(s *VppUdpProxySuite) {
	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)

	targetUri := fmt.Sprintf("http://%s:%d/.well-known/masque/udp/example.com/80/", s.VppProxyAddr(), s.Ports.Proxy)
	c := s.NewConnectUdpClient(s.MaxTimeout, true)
	err := c.Dial(proxyAddress, targetUri)
	AssertNotNil(err, "name resolution not supported")

	targetUri = fmt.Sprintf("http://%s:%d/.well-known/masque/udp/1.2.3.4/800000000/", s.VppProxyAddr(), s.Ports.Proxy)
	c = s.NewConnectUdpClient(s.MaxTimeout, true)
	err = c.Dial(proxyAddress, targetUri)
	AssertNotNil(err, "invalid port number")

	targetUri = fmt.Sprintf("http://%s:%d/masque/udp/1.2.3.4/80/", s.VppProxyAddr(), s.Ports.Proxy)
	c = s.NewConnectUdpClient(s.MaxTimeout, true)
	err = c.Dial(proxyAddress, targetUri)
	AssertNotNil(err, "invalid prefix")
}

func VppConnectUdpInvalidCapsuleTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s:%d/.well-known/masque/udp/%s/%d/", s.VppProxyAddr(), s.Ports.Proxy, s.ServerAddr(), s.Ports.Server)
	c := s.NewConnectUdpClient(s.MaxTimeout, true)
	err := c.Dial(proxyAddress, targetUri)
	AssertNil(err, fmt.Sprint(err))
	defer c.Close()

	// Capsule length is set to 494878333 which exceed maximum allowed UDP payload length 65527 and connection must be aborted
	capsule := []byte{
		0x00,                   // type
		0x9D, 0x7F, 0x3E, 0x7D, // length
		0x00,                                                                         // context ID
		0x4B, 0x6E, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x6F, 0x66, 0x20, 0x4E, 0x69, // some extra junk
	}
	n, err := c.Conn.Write(capsule)
	AssertNil(err, fmt.Sprint(err))
	AssertEqual(n, len(capsule))
	b := make([]byte, 1)
	_, err = c.Conn.Read(b)
	AssertMatchError(err, io.EOF, "connection not closed by proxy")
}

func VppConnectUdpOversizedCapsuleTest(s *VppUdpProxySuite) {
	const fifoSize = 4096
	const timeout = 10 * time.Second
	server := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer server.Close()

	vpp := s.Containers.VppProxy.VppInstance
	Log(vpp.Vppctl("test proxy server fifo-size %d max-fifo-size %d server-uri http://%s/%d",
		fifoSize, fifoSize, s.VppProxyAddr(), s.Ports.Proxy))
	proxy := net.JoinHostPort(s.VppProxyAddr(), strconv.Itoa(s.Ports.Proxy))
	target := fmt.Sprintf("http://%s/.well-known/masque/udp/%s/%d/", proxy, s.ServerAddr(), s.Ports.Server)
	c := s.NewConnectUdpClient(timeout, true)
	AssertNil(c.Dial(proxy, target))
	defer c.Close()

	data := []byte("hello")
	AssertNil(c.WriteDgramCapsule(data))
	payload, err := c.ReadDgramCapsule()
	AssertNil(err)
	AssertEqual(data, payload)

	// The UDP payload fits by itself. The app FIFO also needs room for the datagram header.
	// The capsule is also larger than the transport FIFO, so it spans receive callbacks.
	header := quicvarint.Append(nil, 0)
	header = quicvarint.Append(header, fifoSize+1) // The capsule value includes the Context ID.
	header = quicvarint.Append(header, 0)
	AssertNil(c.Conn.SetDeadline(time.Now().Add(timeout)))
	n, err := c.Conn.Write(header)
	AssertNil(err)
	AssertEqual(len(header), n)
	oversized := bytes.Repeat([]byte{0x41}, fifoSize)
	n, err = c.Conn.Write(oversized)
	AssertNil(err)
	AssertEqual(len(oversized), n)

	data = []byte("world")
	AssertNil(c.WriteDgramCapsule(data))
	payload, err = c.ReadDgramCapsule()
	AssertNil(err)
	AssertEqual(data, payload)
}

func VppConnectUdpHttp2OversizedCapsuleTest(s *VppUdpProxySuite) {
	const fifoSize = 4096
	const timeout = 10 * time.Second
	const streamID = uint32(1)
	server := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer server.Close()

	vpp := s.Containers.VppProxy.VppInstance
	proxy := net.JoinHostPort(s.VppProxyAddr(), strconv.Itoa(s.Ports.Proxy))
	Log(vpp.Vppctl("test proxy server fifo-size %d max-fifo-size %d server-uri https://%s",
		fifoSize, fifoSize, proxy))
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", proxy,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	AssertNil(err)
	defer conn.Close()
	AssertEqual("h2", conn.ConnectionState().NegotiatedProtocol)
	peer := http2RxHandshake(conn)

	readFrame := func() http2.Frame {
		for {
			frame, err := peer.framer.ReadFrame()
			AssertNil(err)
			handled, err := peer.control(frame)
			AssertNil(err)
			if !handled {
				return frame
			}
		}
	}
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: proxy},
		{Name: ":path", Value: fmt.Sprintf("/.well-known/masque/udp/%s/%d/", s.ServerAddr(), s.Ports.Server)},
		{Name: ":protocol", Value: "connect-udp"},
		{Name: "capsule-protocol", Value: "?1"},
	}
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	AssertNil(peer.headers(streamID, fields, false, false))
	frame := readFrame()
	Expect(frame).To(BeAssignableToTypeOf(&http2.MetaHeadersFrame{}))
	headers := frame.(*http2.MetaHeadersFrame)
	AssertEqual(streamID, headers.StreamID)
	AssertEqual("200", headers.PseudoValue("status"))
	AssertEqual(false, headers.StreamEnded())

	// The UDP payload fits by itself. Adding the session datagram header makes it too large.
	header := quicvarint.Append(nil, 0)
	header = quicvarint.Append(header, fifoSize+1)
	header = quicvarint.Append(header, 0)
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	// Split the capsule length field across DATA frames.
	AssertNil(peer.data(streamID, header[:2], false, 0))
	AssertNil(peer.data(streamID, header[2:], false, 0))

	// The oversized payload spans the stream window. Follow it with a valid capsule.
	capsule := append([]byte{0x00, 0x06, 0x00}, "hello"...)
	wire := append(bytes.Repeat([]byte{0x41}, fifoSize), capsule...)
	AssertNil(peer.data(streamID, wire, false, 0))

	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	var reply []byte
	for len(reply) < len(capsule) {
		frame := readFrame()
		Expect(frame).To(BeAssignableToTypeOf(&http2.DataFrame{}))
		data := frame.(*http2.DataFrame)
		AssertEqual(streamID, data.StreamID)
		AssertEqual(false, data.StreamEnded())
		reply = append(reply, data.Data()...)
	}
	AssertEqual(capsule, reply)
}

func VppConnectUdpUnknownCapsuleTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
	AssertEmpty(vppProxy.Vppctl("test proxy server fifo-size 512k server-uri http://%s/%d access-log",
		s.VppProxyAddr(), s.Ports.Proxy))

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetPath := fmt.Sprintf("/.well-known/masque/udp/%s/%d/", s.ServerAddr(), s.Ports.Server)
	targetUri := "http://" + proxyAddress + targetPath + "?key=value"
	c := s.NewConnectUdpClient(s.MaxTimeout, true)
	err := c.Dial(proxyAddress, targetUri)
	AssertNil(err, fmt.Sprint(err))
	defer c.Close()

	// Send capsule with unknown type 0x40 which is outside range for standards (0x00 - 0x3f)
	// Endpoint that receives capsule with unknown type must silently drop that capsule and skip over to parse the next capsule
	err = c.WriteCapsule(0x4040, []byte("None shall pass"))
	AssertNil(err, fmt.Sprint(err))

	// Send valid capsule to verify that previous was dropped
	data := []byte("hello")
	err = c.WriteDgramCapsule(data)
	AssertNil(err, fmt.Sprint(err))
	payload, err := c.ReadDgramCapsule()
	AssertNil(err, fmt.Sprint(err))
	AssertEqual(data, payload)
	peer := c.Conn.LocalAddr().(*net.TCPAddr).AddrPort()
	AssertNil(c.Close())
	record := checkHttpAccessLogCapsuleFormat(awaitHttpAccessLogRecords(logPath, 1)[0], "rfc9297")
	checkHttpAccessLogRecord(record, peer, 1, "HTTP/1", http.MethodGet, targetPath,
		http.StatusSwitchingProtocols, "completed")
	checkHttpAccessLogBodyBytes(record, len(data), len(payload))
}

func VppConnectUdpHttp3FragmentedCapsuleTest(s *VppUdpProxySuite) {
	const fifoSize = 4096
	const timeout = 10 * time.Second
	server := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer server.Close()

	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), strconv.Itoa(s.Ports.Proxy))
	vpp := s.Containers.VppProxy.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
	AssertEmpty(vpp.Vppctl("test proxy server fifo-size %d max-fifo-size %d server-uri https://%s http3 access-log",
		fifoSize, fifoSize, proxyAddr))

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, proxyAddr,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	AssertNil(err)
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{}).NewClientConn(conn)
	stream, err := client.OpenRequestStream(ctx)
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(timeout)))
	path := fmt.Sprintf("/.well-known/masque/udp/%s/%d/", s.ServerAddr(), s.Ports.Server)
	req, err := http.NewRequest(http.MethodConnect, "https://"+proxyAddr+path, nil)
	AssertNil(err)
	req.Proto = "connect-udp"
	req.Header.Set("Capsule-Protocol", "?1")
	AssertNil(stream.SendRequestHeader(req))
	resp, err := stream.ReadResponse()
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)

	datagram := func(contextID uint64, payload string) []byte {
		var buf bytes.Buffer
		AssertNil(http3.WriteCapsule(&buf, 0, append(quicvarint.Append(nil, contextID), payload...)))
		return buf.Bytes()
	}
	writeData := func(payload []byte) {
		// Each write emits a separate DATA frame.
		n, err := stream.Write(payload)
		AssertNil(err)
		AssertEqual(len(payload), n)
	}

	const firstPayload, secondPayload = "fragmented datagram", "next datagram"
	oversized := datagram(0, strings.Repeat("A", fifoSize))
	unknown := datagram(64, "ignored datagram")
	first := datagram(0, firstPayload)
	second := datagram(0, secondPayload)
	AssertNil(stream.SetDeadline(time.Now().Add(timeout)))
	// Split the oversized capsule's length and payload across DATA frames.
	writeData(oversized[:2])
	writeData(oversized[2 : len(oversized)/2])
	writeData(append(oversized[len(oversized)/2:], unknown[:3]...))
	// Split the two-byte Context ID after its first byte, then split the value and the next payload.
	writeData(unknown[3:5])
	writeData(append(unknown[5:], first[:len(first)-2]...))
	writeData(append(first[len(first)-2:], second...))

	parser := http3.NewCapsuleParser(bufio.NewReader(stream))
	for _, want := range []string{firstPayload, secondPayload} {
		capsuleType, value, err := parser.Next()
		AssertNil(err, "expected a datagram echo on the same tunnel")
		AssertEqual(http3.CapsuleType(0), capsuleType)
		payload, err := io.ReadAll(value)
		AssertNil(err)
		AssertEqual(append([]byte{0}, want...), payload)
	}

	// This fixture has one QUIC connection. Match its request stream by stream ID.
	streamSession := http3QuicStreamSession(stream.StreamID())
	sessionDetails := func() string { return vpp.Vppctl("show session verbose 2") }
	// The echoes confirm that VPP consumed the earlier DATA frames. Record the
	// RX FIFO position so the wait below includes the short capsule's DATA header.
	before := streamSession(sessionDetails())
	streamHeader, _, _ := strings.Cut(before, "\n")
	AssertContains(streamHeader, "ESTABLISHED")
	transportID, _, _ := strings.Cut(strings.TrimPrefix(streamHeader, "["), "]")
	position := regexp.MustCompile(http3EmptyRxFIFOPrefix + `([0-9]+) tail `).FindStringSubmatch(before)
	Expect(position).To(HaveLen(2), "expected a drained QUIC RX FIFO after the echoes\n%s", before)
	head, err := strconv.Atoi(position[1])
	AssertNil(err)

	partial := first[:len(first)-1]
	AssertNil(stream.SetWriteDeadline(time.Now().Add(timeout)))
	writeData(partial)
	consumed := head + len(http3FinFrame(0, partial))
	drained := fmt.Sprintf(http3EmptyRxFIFOPrefix+`%d tail %d `, consumed, consumed)
	tunnelEstablished := fmt.Sprintf(`(?m)^\[[0-9]+:[0-9]+\]\[H3\][^\r\n]* ts %s[ \t]+ESTABLISHED[ \t]*\r?$`, transportID)
	Eventually(sessionDetails, timeout, 100*time.Millisecond).Should(And(
		WithTransform(streamSession, And(HavePrefix(streamHeader+"\n"), MatchRegexp(drained))),
		MatchRegexp(tunnelEstablished),
	), "VPP must consume the partial capsule and keep the tunnel open before FIN")
	AssertNil(context.Cause(stream.Context()), "peer stopped the tunnel before FIN")

	// End the stream at a DATA frame boundary with an unfinished datagram.
	AssertNil(stream.Close())
	AssertNil(stream.SetReadDeadline(time.Now().Add(timeout)))
	_, _, err = parser.Next()
	AssertMatchError(err, &quic.StreamError{
		StreamID:  stream.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError),
		Remote:    true,
	}, "expected stream reset after FIN")
	record := checkHttpAccessLogCapsuleFormat(awaitHttpAccessLogRecords(logPath, 1)[0], "rfc9297")
	checkHttpAccessLogRecord(record, http3AccessLogPeer(conn, s.ClientAddr()), uint64(stream.StreamID()),
		"HTTP/3", http.MethodConnect, path, http.StatusOK, "aborted")
	payloadBytes := len(firstPayload) + len(secondPayload)
	checkHttpAccessLogBodyBytes(record, payloadBytes, payloadBytes)
}

func VppConnectUdpClientCloseTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s:%d/.well-known/masque/udp/%s/%d/", s.VppProxyAddr(), s.Ports.Proxy, s.ServerAddr(), s.Ports.Server)
	c := s.NewConnectUdpClient(s.MaxTimeout, true)
	err := c.Dial(proxyAddress, targetUri)
	AssertNil(err, fmt.Sprint(err))

	err = c.Close()
	AssertNil(err, fmt.Sprint(err))
	proxyClientConn := fmt.Sprintf("[T] %s:%d->%s", s.VppProxyAddr(), s.Ports.Proxy, s.ClientAddr())
	proxyTargetConn := fmt.Sprintf("[U] %s:", s.Interfaces.Server.Host.Ip4AddressString())
	for range 10 {
		o := vppProxy.Vppctl("show session verbose 2")
		if !strings.Contains(o, proxyClientConn) {
			break
		}
		time.Sleep(1 * time.Second)
	}
	sessions := vppProxy.Vppctl("show session verbose 2")
	Log(sessions)
	AssertNotContains(sessions, proxyClientConn, "client-proxy session not closed")
	AssertNotContains(sessions, proxyTargetConn, "proxy-server session not closed")
}

func vppConnectUdpStressLoad(s *VppUdpProxySuite) {
	var (
		connectError, timeout, readError, writeError, invalidData, total atomic.Uint32
		wg                                                               sync.WaitGroup
	)

	proxyAddress := fmt.Sprintf("%s:%d", s.VppProxyAddr(), s.Ports.Proxy)
	targetUri := fmt.Sprintf("http://%s/.well-known/masque/udp/%s/%d/", proxyAddress, s.ServerAddr(), s.Ports.Server)

	// warm-up
	warmUp := s.NewConnectUdpClient(s.MaxTimeout, false)
	err := warmUp.Dial(proxyAddress, targetUri)
	AssertNil(err, fmt.Sprint(err))
	defer warmUp.Close()
	data := []byte("hello")
	err = warmUp.WriteDgramCapsule(data)
	AssertNil(err, fmt.Sprint(err))
	payload, err := warmUp.ReadDgramCapsule()
	AssertNil(err, fmt.Sprint(err))
	AssertEqual(data, payload)
	warmUp.Close()

	stop := make(chan struct{})

	Log("Running 30s test @ " + targetUri)
	for range 1000 {
		wg.Add(1)
		go func() {
			var tot, timed, re, we uint32
			defer wg.Done()
			defer func() {
				total.Add(tot)
				timeout.Add(timed)
				readError.Add(re)
				writeError.Add(we)
			}()
		restart:
			c := s.NewConnectUdpClient(s.MaxTimeout, false)
			e := c.Dial(proxyAddress, targetUri)
			if e != nil {
				connectError.Add(1)
				return
			}
			defer c.Close()

			req := make([]byte, 64)
			rand.Read(req)

			for {
				select {
				default:
					tot += 1
					e = c.WriteDgramCapsule(req)
					if e != nil {
						if errors.Is(e, os.ErrDeadlineExceeded) {
							timed += 1
						} else {
							we += 1
						}
						continue
					}
					resp, e := c.ReadDgramCapsule()
					if e != nil {
						if errors.Is(e, os.ErrDeadlineExceeded) {
							timed += 1
						} else if errors.Is(e, &CapsuleParseError{}) {
							invalidData.Add(1)
						} else {
							re += 1
						}
						c.Close()
						goto restart
					}
					if !bytes.Equal(req, resp) {
						invalidData.Add(1)
						c.Close()
						goto restart
					}
				case <-stop:
					return
				}
			}
		}()
	}
	for range 30 {
		GinkgoWriter.Print(".")
		time.Sleep(time.Second)
	}
	GinkgoWriter.Print("\n")
	close(stop) // tell clients to stop
	wg.Wait()   // wait until clients finish
	successRatio := (float64(total.Load()-(timeout.Load()+readError.Load()+writeError.Load()+invalidData.Load())) / float64(total.Load())) * 100.0
	summary := fmt.Sprintf("1000 connections %d requests in 30s", total.Load())
	report := fmt.Sprintf("Requests/sec: %d\n", total.Load()/30)
	report += fmt.Sprintf("Errors: timeout %d, read %d, write %d, invalid data received %d, connection %d\n", timeout.Load(), readError.Load(), writeError.Load(), invalidData.Load(), connectError.Load())
	report += fmt.Sprintf("Successes ratio: %.2f%%\n", successRatio)
	AddReportEntry(summary, report)
	AssertGreaterEqual(successRatio, 90.0)
}

func VppConnectUdpStressTest(s *VppUdpProxySuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))

	// no goVPP less noise
	vppProxy.Disconnect()

	vppConnectUdpStressLoad(s)
}

func VppConnectUdpStressMWTest(s *VppUdpProxySuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), s.Ports.Server)
	defer remoteServerConn.Close()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri http://%s/%d", s.VppProxyAddr(), s.Ports.Proxy)
	Log(vppProxy.Vppctl(cmd))

	// no goVPP less noise
	vppProxy.Disconnect()

	vppConnectUdpStressLoad(s)
}

func setupMasqueWithClientTimeWait(s *MasqueSuite, serverExtraArgs ...string) {
	var tcpConfig Stanza
	tcpConfig.NewStanza("tcp").Append("timewait-time 5").Close()
	s.SetupTestWithClientConfig(tcpConfig, serverExtraArgs...)
}

func vppConnectProxyClientCheckCleanup(s *MasqueSuite) {
	clientVpp := s.Containers.VppClient.VppInstance
	closed := false
	for range 35 {
		o := clientVpp.Vppctl("show http connect proxy client sessions")
		if !strings.Contains(o, "session [") {
			closed = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	if !closed {
		s.SkipIfWrongWorkerThread("connect proxy session not closed")
	}
	AssertEqual(closed, true, "connect proxy session not closed")
	stats := clientVpp.Vppctl("show http stats")
	streamsOpened := HttpStatTotal(stats, "application streams opened")
	streamsClosed := HttpStatTotal(stats, "application streams closed")
	// one stream for http/2 connection (parent stays open)
	if streamsOpened-streamsClosed != 1 {
		s.SkipIfWrongWorkerThread("only parent stream should stay open")
	}
	AssertEqual(streamsOpened-streamsClosed, 1, "only parent stream should stays open")
}

func vppConnectProxyServerCheckCleanup(s *MasqueSuite, IsHttp3 bool) {
	serverVpp := s.Containers.VppServer.VppInstance
	// Unfiltered verbose output can omit a worker with many TCP sessions in TIME_WAIT.
	h2Sessions, h3Sessions := 0, 0
	for thread := 0; thread <= serverVpp.CpuConfig.NumWorkers; thread++ {
		o := serverVpp.Vppctl("show session thread %d proto http verbose force-print", thread)
		h2Sessions += strings.Count(o, "[H2]")
		h3Sessions += strings.Count(o, "[H3]")
	}
	if IsHttp3 {
		if h3Sessions != 2 {
			s.SkipIfWrongWorkerThread("unexpected HTTP/3 sessions after cleanup")
		}
		AssertEqual(2, h3Sessions, "there should be http/3 connection session and parent stream")
	} else {
		if h2Sessions != 1 {
			s.SkipIfWrongWorkerThread("unexpected HTTP/2 sessions after cleanup")
		}
		AssertEqual(1, h2Sessions, "there should be http/2 connection session")
	}
	stats := serverVpp.Vppctl("show http stats")
	streamsOpened := HttpStatTotal(stats, "application streams opened")
	streamsClosed := HttpStatTotal(stats, "application streams closed")
	if IsHttp3 {
		if streamsOpened-streamsClosed != 1 {
			s.SkipIfWrongWorkerThread("all tunnel streams should be closed")
		}
		AssertEqual(streamsOpened-streamsClosed, 1, "all tunnel streams should be closed")
	} else {
		if streamsOpened-streamsClosed != 0 {
			s.SkipIfWrongWorkerThread("all tunnel streams should be closed")
		}
		AssertEqual(streamsOpened-streamsClosed, 0, "all tunnel streams should be closed")
	}
}

func VppConnectProxyClientDownloadTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("tcp", s.Ports.NginxSsl)
	cmd := fmt.Sprintf("http connect proxy client listener add listener tcp://0.0.0.0:%s", s.Ports.Nginx)
	Log(clientVpp.Vppctl(cmd))
	o := clientVpp.Vppctl("show http connect proxy client listeners")
	Log(o)
	AssertContains(o, "tcp://0.0.0.0:"+s.Ports.Nginx)
	AssertContains(o, "tcp://0.0.0.0:"+s.Ports.NginxSsl)

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.1"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	AssertNil(<-finished)
	// test client initiated stream close
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)
	// verify that masque proxy server was talking to nginx
	logPath := s.Containers.NginxServer.GetHostWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	AssertNil(err)
	Log(string(logContents))
	AssertContains(string(logContents), s.Interfaces.Server.Ip4AddressString())
}

func VppConnectProxyClientDownloadUdpTest(_ SpecContext, s *MasqueSuite) {
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("udp", s.Ports.NginxSsl)
	Log(clientVpp.Vppctl("show http connect proxy client listeners"))

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http3-only"})
	}()
	AssertNil(<-finished)
	// verify that masque proxy server was talking to nginx
	logPath := s.Containers.NginxServer.GetHostWorkDir() + "/" + s.Containers.NginxServer.Name + "-access.log"
	logContents, err := exechelper.Output("cat " + logPath)
	AssertNil(err)
	Log(string(logContents))
	AssertContains(string(logContents), s.Interfaces.Server.Ip4AddressString())
}

func VppConnectProxyClientUploadTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.NginxSsl)

	fileName := "/tmp/test_file"
	defer os.Remove(fileName)
	fallocate := exec.Command("fallocate", "-l", "10MB", fileName)
	_, err := fallocate.CombinedOutput()
	AssertNil(err)

	uri := fmt.Sprintf("https://%s:%s/upload/testFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "201", 30, []string{"--http1.1", "-T", fileName})
	}()
	AssertNil(<-finished)
}

func VppConnectProxyClientUploadUdpTest(_ SpecContext, s *MasqueSuite) {
	s.StartNginxServer()
	s.ProxyClientConnect("udp", s.Ports.NginxSsl)

	fileName := "/tmp/test_file"
	defer os.Remove(fileName)
	fallocate := exec.Command("fallocate", "-l", "10MB", fileName)
	_, err := fallocate.CombinedOutput()
	AssertNil(err)

	uri := fmt.Sprintf("https://%s:%s/upload/testFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "201", 30, []string{"--http3-only", "-T", fileName})
	}()
	AssertNil(<-finished)
}

func VppConnectProxyDraft03MWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("enable-masque-draft-03")
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("udp", s.Ports.NginxSsl, "masque-draft-03")
	Log(clientVpp.Vppctl("show http connect proxy client listeners"))

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http3-only"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	Log(clientVpp.Vppctl("show session verbose 2"))
	AssertNil(<-finished)
}

func vppConnectProxyIperfTcp(s *MasqueSuite, extraArgs ...string) {
	s.Containers.IperfServer.Run()
	s.ProxyClientConnect("tcp", s.Ports.Nginx, extraArgs...)
	clientVpp := s.Containers.VppClient.VppInstance

	cmd := fmt.Sprintf("iperf3 -s --one-off -D -B %s -p %s --logfile %s", s.NginxAddr(), s.Ports.Nginx, IperfLogFileName(s.Containers.IperfServer))
	o, err := s.Containers.IperfServer.Exec(true, cmd)

	AssertNil(err, o)

	// iperf3 may daemonize before its listener is ready.
	cmd = fmt.Sprintf(`sh -c 'for i in $(seq 1 50); do ss -ltn | grep -Eq ":%s[[:space:]]" && exit 0; sleep 0.1; done; ss -ltn; exit 1'`, s.Ports.Nginx)
	o, err = s.Containers.IperfServer.Exec(false, cmd)
	AssertNil(err, o)
	Log("server running")

	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartIperfClient(finished, s.Interfaces.Client.Host.Ip4AddressString(), s.NginxAddr(), s.Ports.Nginx,
			s.NetNamespaces.Client, []string{"-P", "4"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	err = <-finished
	fileLog, _ := s.Containers.IperfServer.Exec(false, "cat "+IperfLogFileName(s.Containers.IperfServer))
	Log("*** Server logs: \n%s\n***", fileLog)
	AssertNil(err)
}

func VppConnectProxyIperfTcpTest(_ SpecContext, s *MasqueSuite) {
	vppConnectProxyIperfTcp(s)
}

func vppConnectProxyIperfUdp(s *MasqueSuite, extraArgs ...string) {
	s.Containers.IperfServer.Run()
	// test listen all, we are running solo anyway
	s.ProxyClientConnect("udp", "0", extraArgs...)
	clientVpp := s.Containers.VppClient.VppInstance
	cmd := "http connect proxy client listener add listener tcp://0.0.0.0:0"
	Log(clientVpp.Vppctl(cmd))

	cmd = fmt.Sprintf("iperf3 -s --one-off -D -B %s -p %s --logfile %s", s.NginxAddr(), s.Ports.Nginx, IperfLogFileName(s.Containers.IperfServer))
	o, err := s.Containers.IperfServer.Exec(true, cmd)

	AssertNil(err, o)
	Log("server running")

	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartIperfClient(finished, s.Interfaces.Client.Host.Ip4AddressString(), s.NginxAddr(), s.Ports.Nginx,
			s.NetNamespaces.Client, []string{"-u", "-P", "4"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	err = <-finished
	fileLog, _ := s.Containers.IperfServer.Exec(false, "cat "+IperfLogFileName(s.Containers.IperfServer))
	Log("*** Server logs: \n%s\n***", fileLog)
	AssertNil(err)
	// server report tiny interval >10sec, sometimes one of connections might not be able to rx any data,
	// so do check only for first 68 lines
	lines := strings.Split(fileLog, "\n")
	AssertNotContains(lines[:68], "0.00 Bytes  0.00 bits/sec")
}

func VppConnectProxyIperfUdpTest(_ SpecContext, s *MasqueSuite) {
	vppConnectProxyIperfUdp(s)
}

const connectProxyIperfFinWait2 = 5 * time.Second

func connectProxyFinWait2Config(finWait2 time.Duration) Stanza {
	var tcpConfig Stanza
	tcpConfig.NewStanza("tcp").Append(fmt.Sprintf("finwait2-time %d", finWait2/time.Second)).Close()
	return tcpConfig
}

func VppConnectProxyIperfTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTestWithClientConfig(connectProxyFinWait2Config(connectProxyIperfFinWait2))
	vppConnectProxyIperfTcp(s)
	// test server send rst_stream (iperf data flows)
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)
}

func VppConnectProxyIperfUdpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	vppConnectProxyIperfUdp(s)
	clientVpp := s.Containers.VppClient.VppInstance
	closed := false
	for range 60 {
		o := clientVpp.Vppctl("show http connect proxy client sessions")
		if !strings.Contains(o, "] tcp ") {
			closed = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	if !closed {
		s.SkipIfWrongWorkerThread("connect proxy TCP sessions not closed")
	}
	AssertEqual(closed, true)
}

func VppConnectProxyClientTargetUnreachableMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.Unused)

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.Unused)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.1"})
	}()
	AssertNotNil(<-finished)

	vppConnectProxyClientCheckCleanup(s)
}

func VppConnectProxyClientServerClosedTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	setupMasqueWithClientTimeWait(s)
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("tcp", s.Ports.Nginx)

	uri := fmt.Sprintf("http://%s:%s/64B", s.NginxAddr(), s.Ports.Nginx)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		// run http/1.0 so server start closing
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.0"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	AssertNil(<-finished)
	// test server initiated stream close
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)
}

func VppConnectProxyClientUdpIdleMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.StartNginxServer()
	s.ProxyClientConnect("udp", s.Ports.NginxSsl, "udp-idle-timeout 5")

	uri := fmt.Sprintf("https://%s:%s/64B", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http3-only"})
	}()
	AssertNil(<-finished)

	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)
}

func VppConnectProxyClientConnectTimeoutMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.ExpectedConnectTimeouts = 1
	clientVpp := s.Containers.VppClient.VppInstance
	serverVpp := s.Containers.VppServer.VppInstance

	// Packet loss can outlast the Linux TAP flow cache and change the RX queue.
	// Pin each TAP to one worker, with access and tunnel traffic on different workers.
	for _, side := range []struct {
		vpp    *VppInstance
		access *NetInterface
		tunnel *NetInterface
	}{
		{clientVpp, s.Interfaces.Client, s.Interfaces.TunnelClient},
		{serverVpp, s.Interfaces.Server, s.Interfaces.TunnelServer},
	} {
		for queue := range side.vpp.CpuConfig.NumWorkers {
			AssertEmpty(side.vpp.Vppctl("set interface rx-placement %s queue %d worker 0", side.access.VppName(), queue))
			AssertEmpty(side.vpp.Vppctl("set interface rx-placement %s queue %d worker 1", side.tunnel.VppName(), queue))
		}
	}

	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.Nginx, "connect-timeout 5")
	parentConnection := clientVpp.Vppctl("show http connect proxy client")
	serverAddr := net.JoinHostPort(s.ProxyAddr(), s.Ports.Proxy)
	clientAddr := s.Interfaces.TunnelClient.Ip4AddressString()
	parentTCPPattern := regexp.MustCompile(`\[T\] (` + regexp.QuoteMeta(serverAddr+"->"+clientAddr) + `:[0-9]+)[ \t]+ESTABLISHED\b`)
	sessions := serverVpp.Vppctl("show session verbose")
	parentTCPMatch := parentTCPPattern.FindStringSubmatch(sessions)
	Expect(parentTCPMatch).To(HaveLen(2), "could not find the parent TCP session in:\n%s", sessions)
	parentTCPSession := func() string { return serverVpp.Vppctl("show session tcp %s", parentTCPMatch[1]) }

	// Suppress CONNECT replies
	AssertContains(serverVpp.Vppctl("set nsim poll-main-thread delay 0.01 ms bandwidth 1 gbit packet-size 1400 drop-fraction 1"),
		"drop fraction 1.000000")
	nsim := "nsim output-feature enable-disable " + s.Interfaces.TunnelServer.VppName()
	AssertEmpty(serverVpp.Vppctl(nsim))

	uri := fmt.Sprintf("http://%s:%s/64B", s.NginxAddr(), s.Ports.Nginx)
	cmd := CommandInNetns([]string{"curl", "--noproxy", "*", "--max-time", "1", "--silent", "--show-error", uri}, s.NetNamespaces.Client)
	output, err := cmd.CombinedOutput()
	Log(string(output))
	AssertNotNil(err)
	AssertEqual(cmd.ProcessState.ExitCode(), 28, "curl should time out waiting for the response")
	Eventually(func() int {
		return HttpStatTotal(serverVpp.Vppctl("show http stats"), "responses sent")
	}, 2*time.Second, time.Second).Should(Equal(1))
	// Allow for timer-wheel initialization and early process wakeups.
	Eventually(s.ConnectTimeouts, 12*time.Second, time.Second).Should(Equal(1))

	vppConnectProxyClientCheckCleanup(s)

	// Resume transmission after the client has reset the timed-out stream.
	Expect(parentTCPSession()).To(MatchRegexp(`Tx fifo: cursize [1-9][0-9]* `), "late CONNECT response should still be queued")
	AssertEmpty(serverVpp.Vppctl(nsim + " disable"))
	Eventually(func() bool {
		return HttpStatTotal(clientVpp.Vppctl("show http stats"), "connections protocol error") != 0 ||
			HttpStatTotal(serverVpp.Vppctl("show http stats"), "streams reset by peer") == 1
	}, 15*time.Second, time.Second).Should(BeTrue(), "server did not receive the timed-out stream reset")
	AssertEqual(0, HttpStatTotal(clientVpp.Vppctl("show http stats"), "connections protocol error"))
	// The server can receive RST_STREAM while the dropped reply is still awaiting
	// retransmission. TCP removes these bytes from the TX FIFO once acknowledged.
	Eventually(parentTCPSession, 20*time.Second, 200*time.Millisecond).Should(And(
		ContainSubstring("ESTABLISHED"), ContainSubstring("Tx fifo: cursize 0 "),
	), "late CONNECT response was not acknowledged on the parent TCP connection")
	vppConnectProxyServerCheckCleanup(s, false)

	// Verify that another tunnel works on the original parent connection.
	cmd = CommandInNetns([]string{"curl", "--noproxy", "*", "--max-time", "15", "--fail", "--silent", "--show-error", uri}, s.NetNamespaces.Client)
	output, err = cmd.CombinedOutput()
	Log(string(output))
	if err != nil {
		s.SkipIfWrongWorkerThread("tunnel request on original parent connection failed")
	}
	AssertNil(err)
	AssertEqual(strings.Repeat("x", 64), string(output))
	AssertEqual(parentConnection, clientVpp.Vppctl("show http connect proxy client"), "parent connection changed")
	clientStats := clientVpp.Vppctl("show http stats")
	serverStats := serverVpp.Vppctl("show http stats")
	AssertEqual(1, HttpStatTotal(clientStats, "connections established"))
	AssertEqual(1, HttpStatTotal(serverStats, "connections accepted"))
	AssertEqual(0, HttpStatTotal(clientStats, "connections protocol error"))
	AssertEqual(0, HttpStatTotal(serverStats, "connections protocol error"))
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)
}

func VppConnectProxyMemLeakTest(_ SpecContext, s *MasqueSuite) {
	s.SkipUnlessLeakCheck()

	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.Nginx)

	clientVpp := s.Containers.VppClient.VppInstance
	serverVpp := s.Containers.VppServer.VppInstance
	/* no goVPP less noise */
	clientVpp.Disconnect()
	serverVpp.Disconnect()

	uri := fmt.Sprintf("http://%s:%s/64B", s.NginxAddr(), s.Ports.Nginx)

	/* warmup requests (FIB, pool allocations) */
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		// run http/1.0 so server start closing
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.1"})
	}()
	AssertNil(<-finished)

	/* let's give it some time to clean up sessions, so pool elements can be reused and we have less noise */
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)

	clientVpp.EnableMemoryTrace()
	clientTraces1, err := clientVpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))

	finished = make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		// run http/1.0 so server start closing
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.1"})
	}()
	AssertNil(<-finished)

	/* let's give it some time to clean up sessions */
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)

	clientTraces2, err := clientVpp.GetMemoryTrace()
	AssertNil(err, fmt.Sprint(err))
	clientVpp.MemLeakCheck(clientTraces1, clientTraces2)
}

func VppConnectProxyClientStressMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	setupMasqueWithClientTimeWait(s)
	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.Nginx)

	// try to open more tunnels than SETTINGS_MAX_CONCURRENT_STREAMS, (100 - 1 for parent), to test failed http connects
	uri := fmt.Sprintf("http://%s:%s/64B", s.NginxAddr(), s.Ports.Nginx)
	cmd := CommandInNetns([]string{"ab", "-q", "-l", "-n", "10000", "-c", "102", "-s", "5", "-r", uri}, s.NetNamespaces.Client)
	Log(cmd)
	res, _ := cmd.CombinedOutput()
	Log(string(res))

	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, false)
}

func VppConnectProxyHttp3DownloadTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("tcp", s.Ports.NginxSsl, "http3")
	o := clientVpp.Vppctl("show http connect proxy client listeners")
	Log(o)
	AssertContains(o, "tcp://0.0.0.0:"+s.Ports.NginxSsl)

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 10, []string{"--http1.1"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	AssertNil(<-finished)
	// test client initiated stream close
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, true)
}

func VppConnectProxyHttp3UploadTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.NginxSsl, "http3")

	fileName := "/tmp/test_file"
	defer os.Remove(fileName)
	fallocate := exec.Command("fallocate", "-l", "10MB", fileName)
	_, err := fallocate.CombinedOutput()
	AssertNil(err)

	uri := fmt.Sprintf("https://%s:%s/upload/testFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "201", 30, []string{"--http1.1", "-T", fileName})
	}()
	AssertNil(<-finished)
}

func vppConnectProxyClientHttp3CheckCleanup(s *MasqueSuite) {
	clientVpp := s.Containers.VppClient.VppInstance
	closed := false
	for range 35 {
		o := clientVpp.Vppctl("show http connect proxy client sessions")
		if !strings.Contains(o, "session [") {
			closed = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	if !closed {
		s.SkipIfWrongWorkerThread("connect proxy session not closed")
	}
	AssertEqual(closed, true, "connect proxy session not closed")
}

func VppConnectProxyHttp3IperfTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTestWithClientConfig(connectProxyFinWait2Config(connectProxyIperfFinWait2), "http3")
	vppConnectProxyIperfTcp(s, "http3")
	// The iperf server may reset data connections during teardown.
	vppConnectProxyClientHttp3CheckCleanup(s)
}

func VppConnectProxyHttp3TargetUnreachableMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.Unused, "http3")

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.Unused)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.1"})
	}()
	AssertNotNil(<-finished)

	vppConnectProxyClientHttp3CheckCleanup(s)
	stats := s.Containers.VppClient.VppInstance.Vppctl("show http connect proxy client stats")
	Expect(stats).To(MatchRegexp(`(?m)^ +1 target unreachable\r?$`), "the proxy client must receive the CONNECT rejection")
}

func VppConnectProxyHttp3ServerClosedTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("tcp", s.Ports.Nginx, "http3")

	uri := fmt.Sprintf("http://%s:%s/64B", s.NginxAddr(), s.Ports.Nginx)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		// run http/1.0 so server start closing
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http1.0"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	AssertNil(<-finished)
	// test server initiated stream close
	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, true)
}

func VppConnectProxyHttp3StressMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	setupMasqueWithClientTimeWait(s, "http3")
	s.StartNginxServer()
	s.ProxyClientConnect("tcp", s.Ports.Nginx, "http3")

	uri := fmt.Sprintf("http://%s:%s/64B", s.NginxAddr(), s.Ports.Nginx)
	cmd := CommandInNetns([]string{"ab", "-q", "-l", "-n", "10000", "-c", "100", "-s", "5", "-r", uri}, s.NetNamespaces.Client)
	Log(cmd)
	res, _ := cmd.CombinedOutput()
	Log(string(res))

	Log(s.Containers.VppClient.VppInstance.Vppctl("show http connect proxy client stats"))
	vppConnectProxyClientHttp3CheckCleanup(s)
}

func VppConnectProxyHttp3DownloadUdpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("udp", s.Ports.NginxSsl, "http3")
	Log(clientVpp.Vppctl("show http connect proxy client listeners"))

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http3-only"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	AssertNil(<-finished)
}

func VppConnectProxyHttp3UploadUdpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	s.StartNginxServer()
	s.ProxyClientConnect("udp", s.Ports.NginxSsl, "http3")

	fileName := "/tmp/test_file"
	defer os.Remove(fileName)
	fallocate := exec.Command("fallocate", "-l", "10MB", fileName)
	_, err := fallocate.CombinedOutput()
	AssertNil(err)

	uri := fmt.Sprintf("https://%s:%s/upload/testFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "201", 30, []string{"--http3-only", "-T", fileName})
	}()
	AssertNil(<-finished)
}

func VppConnectProxyHttp3Draft03MWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3", "enable-masque-draft-03")
	s.StartNginxServer()
	clientVpp := s.Containers.VppClient.VppInstance
	s.ProxyClientConnect("udp", s.Ports.NginxSsl, "masque-draft-03", "http3")
	Log(clientVpp.Vppctl("show http connect proxy client listeners"))

	uri := fmt.Sprintf("https://%s:%s/httpTestFile", s.NginxAddr(), s.Ports.NginxSsl)
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, s.NetNamespaces.Client, "200", 30, []string{"--http3-only"})
	}()
	Log(clientVpp.Vppctl("show http connect proxy client sessions"))
	Log(clientVpp.Vppctl("show session verbose 2"))
	AssertNil(<-finished)
}

func VppConnectProxyHttp3IperfUdpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest("http3")
	vppConnectProxyIperfUdp(s, "http3")
}

func connectProxyFinDrainPayload() []byte {
	// Larger than the 512k proxy FIFO to force FIN with queued tunnel data.
	const payloadSize = 4 * 1024 * 1024

	pattern := []byte("0123456789abcdef")
	return bytes.Repeat(pattern, payloadSize/len(pattern))
}

func runFinDrainTcpServer(
	listenAddr string,
	timeout time.Duration,
	handleConn func(context.Context, *net.TCPConn) error,
) (<-chan error, <-chan struct{}, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})

	go func() {
		defer close(done)
		listener, err := net.Listen("tcp", listenAddr)
		if err != nil {
			done <- fmt.Errorf("listen %s failed: %w", listenAddr, err)
			close(ready)
			return
		}
		closeListener := sync.OnceFunc(func() { listener.Close() })
		defer closeListener()
		stopAccept := context.AfterFunc(ctx, closeListener)
		defer stopAccept()
		close(ready)

		tcpListener := listener.(*net.TCPListener)
		if err := tcpListener.SetDeadline(time.Now().Add(timeout)); err != nil {
			done <- fmt.Errorf("set listener deadline failed: %w", err)
			return
		}

		conn, err := tcpListener.AcceptTCP()
		if err != nil {
			done <- fmt.Errorf("accept failed: %w", err)
			return
		}
		closeConn := sync.OnceFunc(func() { conn.Close() })
		defer closeConn()
		stopConn := context.AfterFunc(ctx, closeConn)
		defer stopConn()

		done <- handleConn(ctx, conn)
	}()

	return done, ready, func() {
		cancel()
		// The fixture closes done after releasing its sockets.
		for range done {
		}
	}
}

func runFinDrainTcpServerForClientHalfClose(
	listenAddr string,
	payload []byte,
	reply []byte,
	timeout time.Duration,
	readDelay time.Duration,
) (<-chan error, <-chan struct{}, func()) {
	return runFinDrainTcpServer(listenAddr, timeout, func(_ context.Context, conn *net.TCPConn) error {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return fmt.Errorf("set read deadline failed: %w", err)
		}

		if readDelay > 0 {
			time.Sleep(readDelay)
		}

		got, err := io.ReadAll(conn)
		if err != nil {
			return fmt.Errorf("server read failed: %w", err)
		}

		if !bytes.Equal(got, payload) {
			return fmt.Errorf(
				"payload mismatch: got len=%d, expected len=%d",
				len(got), len(payload),
			)
		}

		if len(reply) > 0 {
			if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
				return fmt.Errorf("set write deadline failed: %w", err)
			}

			if _, err := conn.Write(reply); err != nil {
				return fmt.Errorf("server write response failed: %w", err)
			}
		}

		return nil
	})
}

func runFinDrainTcpServerForServerHalfClose(
	listenAddr string,
	payload []byte,
	reply []byte,
	timeout time.Duration,
	beforeWrite func(context.Context) error,
	readReady <-chan struct{},
) (<-chan error, <-chan struct{}, func()) {
	return runFinDrainTcpServer(listenAddr, timeout, func(ctx context.Context, conn *net.TCPConn) error {
		if err := beforeWrite(ctx); err != nil {
			return err
		}

		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return fmt.Errorf("set write deadline failed: %w", err)
		}

		if _, err := io.Copy(conn, bytes.NewReader(payload)); err != nil {
			return fmt.Errorf("server write payload failed: %w", err)
		}

		if err := conn.CloseWrite(); err != nil {
			return fmt.Errorf("server half-close failed: %w", err)
		}

		if readReady != nil {
			select {
			case <-readReady:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return fmt.Errorf("set read deadline failed: %w", err)
		}

		got, err := io.ReadAll(conn)
		if err != nil {
			return fmt.Errorf("server read after half-close failed: %w", err)
		}

		if !bytes.Equal(got, reply) {
			return fmt.Errorf(
				"post-half-close payload mismatch: got len=%d, expected len=%d",
				len(got), len(reply),
			)
		}

		return nil
	})
}

func runFinDrainTcpClient(
	netns string,
	address string,
	input []byte,
	args []string,
	python string,
) ([]byte, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("split client address %s failed: %w", address, err)
	}

	cmdArgs := []string{"netns", "exec", netns, "python3", "-c", python, host, port}
	cmdArgs = append(cmdArgs, args...)
	cmd := exec.Command("ip", cmdArgs...)
	cmd.Stdin = bytes.NewReader(input)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("client in netns %s failed: %w\n%s", netns, err, string(output))
	}

	return output, nil
}

func runFinDrainTcpClientHalfClose(
	netns string,
	address string,
	payload []byte,
	expectedReply []byte,
	timeout time.Duration,
) error {
	responseLen := strconv.Itoa(len(expectedReply))

	python := `
import socket
import sys

host = sys.argv[1]
port = int(sys.argv[2])
timeout = float(sys.argv[3])
response_len = int(sys.argv[4])
data = sys.stdin.buffer.read()

s = socket.create_connection((host, port), timeout)
s.settimeout(timeout)
s.sendall(data)
s.shutdown(socket.SHUT_WR)

out = bytearray()
while len(out) < response_len:
    chunk = s.recv(response_len - len(out))
    if not chunk:
        break
    out.extend(chunk)

s.close()
sys.stdout.buffer.write(out)
`

	output, err := runFinDrainTcpClient(
		netns,
		address,
		payload,
		[]string{strconv.Itoa(int(timeout.Seconds())), responseLen},
		python,
	)
	if err != nil {
		return err
	}

	if !bytes.Equal(output, expectedReply) {
		return fmt.Errorf(
			"client output mismatch: got len=%d, expected len=%d",
			len(output), len(expectedReply),
		)
	}

	return nil
}

func runFinDrainTcpClientForServerHalfClose(
	netns string,
	address string,
	reply []byte,
	expectedPayload []byte,
	timeout time.Duration,
	readDelay time.Duration,
) error {
	readDelaySeconds := strconv.FormatFloat(readDelay.Seconds(), 'f', -1, 64)

	python := `
import socket
import sys
import time

host = sys.argv[1]
port = int(sys.argv[2])
timeout = float(sys.argv[3])
read_delay = float(sys.argv[4])
data = sys.stdin.buffer.read()

s = socket.create_connection((host, port), timeout)
s.settimeout(timeout)

if read_delay > 0:
    time.sleep(read_delay)

out = bytearray()
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    out.extend(chunk)

if data:
    s.sendall(data)
    s.shutdown(socket.SHUT_WR)

s.close()
sys.stdout.buffer.write(out)
`

	output, err := runFinDrainTcpClient(
		netns,
		address,
		reply,
		[]string{strconv.Itoa(int(timeout.Seconds())), readDelaySeconds},
		python,
	)
	if err != nil {
		return err
	}

	if !bytes.Equal(output, expectedPayload) {
		return fmt.Errorf(
			"client output mismatch: got len=%d, expected len=%d",
			len(output), len(expectedPayload),
		)
	}

	return nil
}

func runFinDrainTcpExchange(
	s *MasqueSuite,
	isHttp3 bool,
	timeout time.Duration,
	serverDone <-chan error,
	serverReady <-chan struct{},
	runClient func() error,
	exchange string,
) {
	<-serverReady

	select {
	case err := <-serverDone:
		AssertNil(err, "server setup failed")
	default:
	}

	AssertNil(runClient())

	select {
	case err := <-serverDone:
		AssertNil(err, fmt.Sprintf("server failed during %s", exchange))
	case <-time.After(timeout):
		AssertFail("timed out waiting for TCP server to complete %s", exchange)
	}

	vppConnectProxyClientCheckCleanup(s)
	vppConnectProxyServerCheckCleanup(s, isHttp3)
}

func vppConnectProxyClientFinDrainTcp(s *MasqueSuite, targetAddr string, isHttp3 bool, payload []byte) {
	timeout := 30 * time.Second
	serverResponse := []byte("fin-drain-response")

	// Delay reads so client FIN can arrive while tunnel data is still queued.
	serverDone, serverReady, stopServer := runFinDrainTcpServerForClientHalfClose(
		targetAddr,
		payload,
		serverResponse,
		timeout,
		500*time.Millisecond,
	)
	defer stopServer()

	runFinDrainTcpExchange(s, isHttp3, timeout, serverDone, serverReady, func() error {
		return runFinDrainTcpClientHalfClose(
			s.NetNamespaces.Client,
			targetAddr,
			payload,
			serverResponse,
			timeout,
		)
	}, "client-side FIN-drain exchange")
}

func vppConnectProxyServerFinDrainTcp(s *MasqueSuite, targetAddr string, isHttp3 bool, payload []byte) {
	timeout := 30 * time.Second
	clientResponse := []byte("fin-drain-client-response")

	// Let CONNECT response open the HTTP stream before TCP server sends FIN.
	serverDone, serverReady, stopServer := runFinDrainTcpServerForServerHalfClose(
		targetAddr,
		payload,
		clientResponse,
		timeout,
		func(context.Context) error {
			time.Sleep(500 * time.Millisecond)
			return nil
		},
		nil,
	)
	defer stopServer()

	runFinDrainTcpExchange(s, isHttp3, timeout, serverDone, serverReady, func() error {
		return runFinDrainTcpClientForServerHalfClose(
			s.NetNamespaces.Client,
			targetAddr,
			clientResponse,
			payload,
			timeout,
			time.Second,
		)
	}, "server-side FIN-drain exchange")
}

func vppConnectProxyFinDrainTcp(s *MasqueSuite, isHttp3 bool) {
	if isHttp3 {
		s.ProxyClientConnect("tcp", s.Ports.Nginx, "http3")
	} else {
		s.ProxyClientConnect("tcp", s.Ports.Nginx)
	}

	targetAddr := net.JoinHostPort(s.NginxAddr(), s.Ports.Nginx)
	payload := connectProxyFinDrainPayload()
	Log("client half close")
	vppConnectProxyClientFinDrainTcp(s, targetAddr, isHttp3, payload)
	Log("server half close")
	vppConnectProxyServerFinDrainTcp(s, targetAddr, isHttp3, payload)
}

func VppConnectProxyHttp2FinDrainTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	setupMasqueWithClientTimeWait(s)
	vppConnectProxyFinDrainTcp(s, false)
}

func VppConnectProxyHttp3FinDrainTcpMWTest(s *MasqueSuite) {
	s.CpusPerVppContainer = 3
	setupMasqueWithClientTimeWait(s, "http3")
	vppConnectProxyFinDrainTcp(s, true)
}

const connectProxyFullCloseFinWait2 = 18 * time.Second

func setupMasqueFullCloseTcp(s *MasqueSuite, protocol ...string) {
	// The clear session CLI must notify the application on the socket's thread.
	s.CpusPerVppContainer = 1
	// Keep the target leg in CLOSE_WAIT while the test observes the client timer.
	var serverConfig Stanza
	serverConfig.NewStanza("tcp").Append("closewait-time 60").Close()
	s.SetupTestWithConfig(connectProxyFinWait2Config(connectProxyFullCloseFinWait2), serverConfig, protocol...)
}

func VppConnectProxyHttp2FullCloseTcpTest(ctx SpecContext, s *MasqueSuite) {
	vppConnectProxyFullCloseTcp(ctx, s)
}

func VppConnectProxyHttp3FullCloseTcpTest(ctx SpecContext, s *MasqueSuite) {
	vppConnectProxyFullCloseTcp(ctx, s, "http3")
}

func vppConnectProxyFullCloseTcp(ctx context.Context, s *MasqueSuite, protocol ...string) {
	const setupTimeout = 15 * time.Second
	const pollInterval = 100 * time.Millisecond
	const finWait2 = connectProxyFullCloseFinWait2
	const maxEntryPollLag = 6 * time.Second
	const resetTimingTolerance = 250 * time.Millisecond
	const cleanupSlack = 4 * time.Second
	vpp := s.Containers.VppClient.VppInstance
	serverVpp := s.Containers.VppServer.VppInstance
	connectCtx, cancelConnect := context.WithTimeout(ctx, setupTimeout)
	defer cancelConnect()
	AssertNil(s.ProxyClientConnectContext(connectCtx, "tcp", s.Ports.Nginx, protocol...))
	cancelConnect()

	vppctl := func(instance *VppInstance, command string) string {
		cliCtx, cancelCLI := context.WithTimeout(ctx, setupTimeout)
		defer cancelCLI()
		output, err := instance.VppctlContext(cliCtx, command)
		AssertNil(err, command)
		return output
	}
	serverCountPattern := regexp.MustCompile(`(?m)^Thread 0: (\d+) sessions matched filter[ \t\r]*$`)
	serverParentPattern := regexp.MustCompile(`(?m)^ flags: [^\r\n]*\bis-parent\b[^\r\n]*\r?\n(?: [^\r\n]*\r?\n)* session: state: ready\b`)
	serverHTTPState := func(ctx context.Context) (count int, parentReady bool, err error) {
		// Both proxies run on the main thread. The filter count includes transport-deleted sessions.
		output, err := serverVpp.VppctlContext(ctx, "show session thread 0 proto http verbose 2 force-print")
		if err != nil {
			return 0, false, err
		}
		match := serverCountPattern.FindStringSubmatch(output)
		if match == nil {
			return 0, false, fmt.Errorf("unexpected server HTTP session count: %q", output)
		}
		count, err = strconv.Atoi(match[1])
		if len(protocol) > 0 && protocol[0] == "http3" {
			// HTTP/3 can expose the unused lower-numbered request stream when the CONNECT arrives.
			count -= strings.Count(output, " req state: wait transport method")
		}
		return count, serverParentPattern.MatchString(output), err
	}
	serverSetupCtx, cancelServerSetup := context.WithTimeout(ctx, setupTimeout)
	defer cancelServerSetup()
	var serverBaseline int
	Eventually(serverSetupCtx, func(g Gomega) {
		count, parentReady, err := serverHTTPState(serverSetupCtx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(parentReady).To(BeTrue())
		serverBaseline = count
	}).WithPolling(pollInterval).Should(Succeed(), "the proxy server must accept its HTTP parent before the tunnel is opened")
	cancelServerSetup()

	closeOnCancel := func(socket io.Closer) func() {
		stop := context.AfterFunc(ctx, func() { socket.Close() })
		return func() {
			stop()
			socket.Close()
		}
	}
	parent := vppctl(vpp, "show http connect proxy client")

	targetAddr := net.JoinHostPort(s.NginxAddr(), s.Ports.Nginx)
	addr, err := net.ResolveTCPAddr("tcp4", targetAddr)
	AssertNil(err)
	listener, err := net.ListenTCP("tcp4", addr)
	AssertNil(err)
	defer closeOnCancel(listener)()

	dialer := net.Dialer{Timeout: setupTimeout, KeepAlive: -1}
	dialPeer := func() net.Conn {
		peer, err := RunInNetns(s.NetNamespaces.Client, func() (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", targetAddr)
		})
		AssertNil(err)
		return peer
	}
	serveRequest := func(target *net.TCPConn, request, response string) {
		AssertNil(target.SetDeadline(time.Now().Add(setupTimeout)))
		data := make([]byte, len(request))
		_, err := io.ReadFull(target, data)
		AssertNil(err)
		AssertEqual(string(data), request)
		_, err = io.WriteString(target, response)
		AssertNil(err)
	}
	peer := dialPeer()
	defer closeOnCancel(peer)()
	peerFD, err := peer.(*net.TCPConn).SyscallConn()
	AssertNil(err)
	peerSocketError := func() (int, error) {
		var errno int
		var optionErr error
		err := peerFD.Control(func(fd uintptr) {
			errno, optionErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
		})
		return errno, errors.Join(err, optionErr)
	}
	AssertNil(peer.SetWriteDeadline(time.Now().Add(setupTimeout)))
	_, err = io.WriteString(peer, "ping")
	AssertNil(err)

	AssertNil(listener.SetDeadline(time.Now().Add(setupTimeout)))
	target, err := listener.AcceptTCP()
	AssertNil(err)
	defer closeOnCancel(target)()
	serveRequest(target, "ping", "pong")
	serverTunnelCtx, cancelServerTunnel := context.WithTimeout(ctx, setupTimeout)
	serverWithTunnel, _, err := serverHTTPState(serverTunnelCtx)
	cancelServerTunnel()
	AssertNil(err, "read the proxy server HTTP session count with the tunnel open")
	Expect(serverWithTunnel).To(Equal(serverBaseline+1), "the proxy server must have one additional CONNECT stream")

	clientAddr := s.Interfaces.Client.Host.Ip4AddressString()
	intercept := regexp.MustCompile(`(?m)^\[(\d+):(\d+)\]\[T\] ` + regexp.QuoteMeta(targetAddr) +
		`->` + regexp.QuoteMeta(clientAddr) + `:\d+[ \t]+FIN_WAIT_2\b`)
	var session []string
	var entryObservedAt time.Time
	// The start of the last poll that missed FIN_WAIT_2 bounds how early the timer was armed.
	entryEarliest := time.Now()
	AssertNil(target.CloseWrite())
	entryCtx, cancelEntry := context.WithTimeout(ctx, finWait2)
	defer cancelEntry()
	Eventually(entryCtx, func(g Gomega) {
		pollStartedAt := time.Now()
		output, err := vpp.VppctlContext(entryCtx, "show session verbose 1")
		pollFinishedAt := time.Now()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(output).NotTo(ContainSubstring("Verbose output suppressed"))
		session = intercept.FindStringSubmatch(output)
		if session == nil {
			entryEarliest = pollStartedAt
		}
		g.Expect(session).To(HaveLen(3), "intercepted TCP socket must enter FIN_WAIT_2\n%s", output)
		entryObservedAt = pollFinishedAt
	}).WithPolling(pollInterval).Should(Succeed())
	cancelEntry()
	Expect(entryObservedAt.Sub(entryEarliest)).To(BeNumerically("<=", maxEntryPollLag),
		"fixture setup must observe FIN_WAIT_2 promptly")
	firstExpiry := entryEarliest.Add(finWait2)
	// The observation lag plus cleanup slack is less than one timer interval.
	cleanupDeadline := entryObservedAt.Add(finWait2 + cleanupSlack)
	fixtureCtx, cancelFixture := context.WithDeadline(ctx, firstExpiry)
	defer cancelFixture()
	AssertNil(peer.SetReadDeadline(firstExpiry))
	reply, err := io.ReadAll(peer)
	AssertNil(err, "TCP peer must receive the response through FIN")
	AssertEqual(string(reply), "pong")
	showSession := func(ctx context.Context) (string, error) {
		return vpp.VppctlContext(ctx, "show session thread %s index %s", session[1], session[2])
	}
	output, err := showSession(fixtureCtx)
	AssertNil(err, "fixture setup must query the half-closed TCP session")
	AssertContains(output, "App half-closed", "fixture setup must find the half-closed TCP session")
	// A restart at full close or on the subsequent payload would expire after the cleanup deadline.
	closeAt := cleanupDeadline.Add(-finWait2 + pollInterval)
	closeTimer := time.NewTimer(time.Until(closeAt))
	defer closeTimer.Stop()
	select {
	case <-closeTimer.C:
	case <-fixtureCtx.Done():
	}
	AssertNil(fixtureCtx.Err(), "fixture setup missed the full-close window")
	Expect(time.Now()).To(BeTemporally("<", firstExpiry), "fixture setup missed the first FIN_WAIT_2 interval")

	// The CLI delivers a disconnect notification to the proxy. Since HTTP
	// half-closed first, the proxy explicitly closes the intercepted TCP leg.
	output, err = vpp.VppctlContext(fixtureCtx, "clear session thread %s session %s", session[1], session[2])
	AssertNil(err, "fixture setup must request full close")
	AssertEqual(strings.TrimSpace(output), "", "fixture setup must request full close")
	rcvNext := regexp.MustCompile(`\brcv_nxt (\d+)`)
	var afterClose string
	Eventually(fixtureCtx, func(g Gomega) {
		output, err := showSession(fixtureCtx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(output).To(And(MatchRegexp(intercept.String()), ContainSubstring("app-closed"),
			Not(ContainSubstring("App half-closed"))))
		match := rcvNext.FindStringSubmatch(output)
		g.Expect(match).To(HaveLen(2), "%s", output)
		afterClose = match[1]
	}).WithPolling(pollInterval).Should(Succeed(), "fixture setup must confirm full close before the first FIN_WAIT_2 expiry")
	AssertNil(fixtureCtx.Err(), "fixture setup missed the post-close send window")
	Expect(time.Now()).To(BeTemporally("<", firstExpiry), "fixture setup missed the first FIN_WAIT_2 interval")
	AssertNil(peer.SetWriteDeadline(firstExpiry))
	_, err = io.WriteString(peer, "post-close payload")
	AssertNil(err)
	// Wait for the payload to leave the peer's send queue so it cannot trigger a reset by retransmitting after expiry.
	Eventually(fixtureCtx, func(g Gomega) {
		output, err := showSession(fixtureCtx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(output).To(MatchRegexp(intercept.String()))
		match := rcvNext.FindStringSubmatch(output)
		g.Expect(match).To(HaveLen(2), "%s", output)
		g.Expect(match[1]).NotTo(Equal(afterClose))
		var queued int
		var ioctlErr error
		err = peerFD.Control(func(fd uintptr) {
			queued, ioctlErr = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		})
		g.Expect(errors.Join(err, ioctlErr)).NotTo(HaveOccurred())
		g.Expect(queued).To(BeZero(), "TCP peer must receive the payload ACK")
		errno, err := peerSocketError()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(errno).To(BeZero(), "TCP peer socket error before timer expiry: %v", unix.Errno(errno))
		g.Expect(time.Now()).To(BeTemporally("<", firstExpiry))
	}).WithPolling(pollInterval).Should(Succeed(), "fixture setup must observe acknowledged post-close data before the first FIN_WAIT_2 expiry")
	cancelFixture()

	cleanupCtx, cancelCleanup := context.WithDeadline(ctx, cleanupDeadline)
	defer cancelCleanup()
	// Observe the reset on the idle peer before CLI polling can delay detection.
	var resetError int
	var resetObservedAt time.Time
	Eventually(cleanupCtx, func(g Gomega) {
		errno, err := peerSocketError()
		observedAt := time.Now()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(errno).NotTo(BeZero())
		resetError = errno
		resetObservedAt = observedAt
	}).WithPolling(pollInterval).Should(Succeed(), "TCP peer must observe the timer reset without sending further data")
	Expect(resetObservedAt).To(BeTemporally(">=", firstExpiry.Add(-resetTimingTolerance)),
		"TCP peer reset before the original FIN_WAIT_2 timer was due")
	Expect(unix.Errno(resetError)).To(Or(Equal(unix.ECONNRESET), Equal(unix.EPIPE)), "TCP peer socket error must indicate a reset")

	Eventually(cleanupCtx, func(g Gomega) {
		output, err := showSession(cleanupCtx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(output).To(ContainSubstring("session is not allocated"))
		sessions, err := vpp.VppctlContext(cleanupCtx, "show http connect proxy client sessions")
		observedAt := time.Now()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(sessions).NotTo(ContainSubstring("session ["))
		g.Expect(observedAt).To(BeTemporally("<=", cleanupDeadline), "cleanup observation arrived after the deadline")
	}).WithPolling(pollInterval).Should(Succeed(), "TCP session and CONNECT tunnel must be freed after one FIN_WAIT_2 interval")
	cancelCleanup()
	Expect(vppctl(vpp, "show tcp stats")).To(MatchRegexp(`(?m)^[ \t]+1 timeout fin-wait-2[ \t\r]*$`))
	serverCleanupCtx, cancelServerCleanup := context.WithTimeout(ctx, setupTimeout)
	defer cancelServerCleanup()
	Eventually(serverCleanupCtx, func(g Gomega) {
		count, _, err := serverHTTPState(serverCleanupCtx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(count).To(Equal(serverBaseline))
	}).WithPolling(pollInterval).Should(Succeed(), "the proxy server must retire its CONNECT stream")
	cancelServerCleanup()

	// Exercise a new CONNECT after the server retires the first stream.
	probePeer := dialPeer()
	defer closeOnCancel(probePeer)()
	AssertNil(probePeer.SetWriteDeadline(time.Now().Add(setupTimeout)))
	_, err = io.WriteString(probePeer, "second request")
	AssertNil(err)
	AssertNil(listener.SetDeadline(time.Now().Add(setupTimeout)))
	probeTarget, err := listener.AcceptTCP()
	AssertNil(err, "the original HTTP parent must carry another CONNECT")
	defer closeOnCancel(probeTarget)()
	const probeReply = "second response"
	serveRequest(probeTarget, "second request", probeReply)
	AssertNil(probePeer.SetReadDeadline(time.Now().Add(setupTimeout)))
	var probeResponse [len(probeReply)]byte
	_, err = io.ReadFull(probePeer, probeResponse[:])
	AssertNil(err, "the second CONNECT must receive the target response")
	AssertEqual(string(probeResponse[:]), probeReply)

	AssertEqual(vppctl(vpp, "show http connect proxy client"), parent, "the proxy must keep its original parent session")
	// The connection counters detect reconnects that reuse a parent session handle.
	Expect(HttpStatTotal(vppctl(vpp, "show http stats"), "connections established")).To(Equal(1),
		"the proxy client must keep the original HTTP connection")
	Expect(HttpStatTotal(vppctl(serverVpp, "show http stats"), "connections accepted")).To(Equal(1),
		"the proxy server must keep the original HTTP connection")
}

func VppConnectProxyHttp1EarlyDataTest(s *VppProxySuite) {
	vppConnectProxyHttp1EarlyData(s, false, false, "")
}

func VppConnectProxyHttp1EarlyDataAndFinTest(s *VppProxySuite) {
	logPath := startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
	vppConnectProxyHttp1EarlyData(s, false, true, logPath)
}

func VppHttpsConnectProxyHttp1EarlyDataTest(s *VppProxySuite) {
	vppConnectProxyHttp1EarlyData(s, true, false, "")
}

func VppHttpsConnectProxyHttp1EarlyDataAndEofTest(s *VppProxySuite) {
	vppConnectProxyHttp1EarlyData(s, true, true, "")
}

const connectAccessLogReply = "reply after client FIN"

func sendConnectAccessLogReply(backend *net.TCPConn, timeout time.Duration) {
	GinkgoHelper()
	AssertNil(backend.SetWriteDeadline(time.Now().Add(timeout)))
	_, err := io.WriteString(backend, connectAccessLogReply)
	AssertNil(err)
	AssertNil(backend.CloseWrite())
}

func vppConnectProxyHttp1EarlyData(s *VppProxySuite, useTLS, earlyEOF bool, logPath string) {
	const timeout = 15 * time.Second
	const first, second = "payload in the CONNECT write", " then in a later write"
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	options := ""
	if logPath != "" {
		options = " access-log"
	}
	AssertEmpty(vpp.Vppctl("test proxy server server-uri %s://%s%s", scheme, proxyAddr, options))

	targetAddr, err := net.ResolveTCPAddr("tcp4", net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server)))
	AssertNil(err)
	listener, err := net.ListenTCP("tcp4", targetAddr)
	AssertNil(err)
	defer listener.Close()
	unblock := BlockInterfaceEgress(s.Interfaces.Server.Host.Name())
	defer unblock()

	raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	tcp := raw.(*net.TCPConn)
	defer tcp.Close()
	AssertNil(tcp.SetDeadline(time.Now().Add(timeout)))
	var conn net.Conn = tcp
	closeWrite := tcp.CloseWrite
	transport := `\[T\][^\n]*->` + regexp.QuoteMeta(tcp.LocalAddr().String())
	eofState := "CLOSE_WAIT"
	if useTLS {
		secure := tls.Client(tlsCloseNotifyConn{tcp}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		AssertNil(secure.Handshake())
		AssertEqual("http/1.1", secure.ConnectionState().NegotiatedProtocol)
		conn = secure
		closeWrite = secure.CloseWrite
		transport = `\[TLS\][^\n]*`
		eofState = "CLOSING"
	}

	expectPending := func(queued int, eof bool) {
		httpState, transportState := "ESTABLISHED", `[A-Z_]+`
		if eof {
			httpState, transportState = "TRANSPORT-CLOSED?", eofState
		}
		Eventually(func() string { return vpp.Vppctl("show session verbose 1") }, timeout, 100*time.Millisecond).
			Should(And(
				MatchRegexp(`\[H1\][^\n]*[ \t]+`+httpState+`[ \t]*0[ \t]+0[ \t]*(\r?\n|$)`),
				MatchRegexp(fmt.Sprintf(`%s[ \t]+%s[ \t]+%d[ \t]+[0-9]+[ \t]*(\r?\n|$)`, transport, transportState, queued)),
			), "the pending CONNECT must keep payload in transport RX while app RX is empty")
	}
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n%s", targetAddr, targetAddr, first)
	AssertNil(err)
	expectPending(len(first), false)
	AssertNil(conn.SetWriteDeadline(time.Now().Add(timeout)))
	_, err = io.WriteString(conn, second)
	AssertNil(err)
	if earlyEOF {
		AssertNil(closeWrite())
	}
	expectPending(len(first)+len(second), earlyEOF)
	unblock()

	AssertNil(conn.SetReadDeadline(time.Now().Add(timeout)))
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	AssertNil(err)
	AssertEqual(http.StatusOK, response.StatusCode)
	AssertNil(listener.SetDeadline(time.Now().Add(timeout)))
	backend, err := listener.AcceptTCP()
	AssertNil(err)
	defer backend.Close()
	AssertNil(backend.SetReadDeadline(time.Now().Add(timeout)))
	got := make([]byte, len(first)+len(second))
	_, err = io.ReadFull(backend, got)
	AssertNil(err, "the backend must receive early payload without another client write")
	AssertEqual(first+second, string(got))
	if !earlyEOF {
		AssertNil(closeWrite())
	}
	n, err := backend.Read(make([]byte, 1))
	AssertEqual(0, n, "the backend must receive exactly the early payload")
	AssertEqual(io.EOF, err, "the backend must receive EOF after the payload")
	if logPath != "" {
		sendConnectAccessLogReply(backend, timeout)
		AssertNil(conn.SetReadDeadline(time.Now().Add(timeout)))
		reply, err := io.ReadAll(reader)
		AssertNil(err)
		AssertEqual(connectAccessLogReply, string(reply))
		record := awaitHttpAccessLogRecords(logPath, 1)[0]
		checkHttpAccessLogRecord(record, tcp.LocalAddr().(*net.TCPAddr).AddrPort(), 1,
			"HTTP/1", http.MethodConnect, targetAddr.String(), http.StatusOK, "completed")
		checkHttpAccessLogBodyBytes(record, len(first)+len(second), len(connectAccessLogReply))
	}
}

func VppConnectProxyHttp1EarlyRejectTest(s *VppProxySuite) {
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	logPath := startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
	AssertEmpty(vpp.Vppctl("test proxy server server-uri http://%s access-log", proxyAddr))
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
	_, err = io.WriteString(conn, "CONNECT invalid.example:443 HTTP/1.1\r\nHost: invalid.example:443\r\nConnection: close\r\n\r\nearly payload")
	AssertNil(err)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	AssertNil(err)
	AssertEqual(http.StatusBadRequest, response.StatusCode)
	AssertEqual(true, response.Close, "the rejection must advertise connection closure")
	_, err = reader.ReadByte()
	AssertEqual(io.EOF, err, "the proxy must close after the rejection")
	record := awaitHttpAccessLogRecords(logPath, 1)[0]
	checkHttpAccessLogRecord(record, conn.LocalAddr().(*net.TCPAddr).AddrPort(), 1,
		"HTTP/1", http.MethodConnect, "invalid.example:443", http.StatusBadRequest, "completed")
	checkHttpAccessLogBodyBytes(record, 0, 0)
}

func VppConnectProxyHttp1ContentLengthTest(s *VppProxySuite) {
	const timeout = 15 * time.Second
	const payload = "ping"
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr, err := net.ResolveTCPAddr("tcp4", net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server)))
	AssertNil(err)
	listener, err := net.ListenTCP("tcp4", targetAddr)
	AssertNil(err)
	defer listener.Close()
	Log(vpp.Vppctl("test proxy server server-uri http://%s", proxyAddr))

	connect := func(length string) *http.Response {
		conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
		AssertNil(err)
		DeferCleanup(conn.Close)
		AssertNil(conn.SetDeadline(time.Now().Add(timeout)))
		_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %s\r\n\r\n%s",
			targetAddr, targetAddr, length, payload)
		AssertNil(err)
		response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		AssertNil(err)
		return response
	}
	for _, length := range []string{"4", "oops", "", "18446744073709551616"} {
		response := connect(length)
		AssertEqual(http.StatusBadRequest, response.StatusCode, "CONNECT with Content-Length %q", length)
		AssertEqual(true, response.Close, "CONNECT framing errors must close the connection")
	}
	AssertNil(listener.SetDeadline(time.Now().Add(100 * time.Millisecond)))
	_, err = listener.AcceptTCP()
	AssertMatchError(err, os.ErrDeadlineExceeded, "invalid CONNECT framing must never reach the backend")

	AssertEqual(http.StatusOK, connect("0").StatusCode)
	AssertNil(listener.SetDeadline(time.Now().Add(timeout)))
	backend, err := listener.AcceptTCP()
	AssertNil(err)
	defer backend.Close()
	AssertNil(backend.SetReadDeadline(time.Now().Add(timeout)))
	got := make([]byte, len(payload))
	_, err = io.ReadFull(backend, got)
	AssertNil(err, "Content-Length: 0 must allow early tunnel data")
	AssertEqual(payload, string(got))
}

func VppConnectProxyHttp1FinDrainTcpTest(s *VppProxySuite) {
	vppConnectProxyHttp1FinDrain(s, false)
}

func VppHttpsConnectProxyHttp1FinDrainTcpTest(s *VppProxySuite) {
	vppConnectProxyHttp1FinDrain(s, true)
}

type tlsCloseNotifyConn struct {
	net.Conn
}

func (c tlsCloseNotifyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		// crypto/tls accepts a bare EOF at a record boundary.
		err = errors.New("TCP EOF before TLS close_notify")
	}
	return n, err
}

func VppConnectProxyHttp1ClientFinDrainTcpTest(s *VppProxySuite) {
	vppConnectProxyHttp1ClientDrain(s, false)
}

func VppHttpsConnectProxyHttp1ClientEofDrainTest(s *VppProxySuite) {
	vppConnectProxyHttp1ClientDrain(s, true)
}

func VppConnectProxyHttp1CancelDrainTest(s *VppProxySuite) {
	vppConnectProxyHttp1Reset(s, false, proxyResetBackendDrain)
}

func VppHttpsConnectProxyHttp1CancelDrainTest(s *VppProxySuite) {
	vppConnectProxyHttp1Reset(s, true, proxyResetBackendDrain)
}

func VppConnectProxyHttp1CancelCleanupTest(s *VppProxySuite) {
	vppConnectProxyHttp1Reset(s, false, proxyResetBackendClose)
}

func vppConnectProxyHttp1Reset(s *VppProxySuite, useTLS bool, action proxyResetBackendAction) {
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	Log(vpp.Vppctl("test proxy server fifo-size 512k max-fifo-size 512k server-uri %s://%s", scheme, proxyAddr))
	sessionBaseline, fifoBaseline := vpp.Vppctl("show session"), proxyActiveFifos(vpp)

	payload := connectProxyResetPayload()
	backendReady, releaseBackend, serverDone, stopServer := runConnectProxyResetBackend(targetAddr, timeout, payload, action)
	defer stopServer()

	raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	tcp := raw.(*net.TCPConn)
	defer tcp.Close()
	AssertNil(tcp.SetDeadline(time.Now().Add(timeout)))
	var conn net.Conn = tcp
	if useTLS {
		conn = tls.Client(tcp, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	}
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	AssertNil(err)
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	AssertNil(err)
	AssertEqual("HTTP/1.1", response.Proto)
	AssertEqual(http.StatusOK, response.StatusCode)
	select {
	case <-backendReady:
	case err := <-serverDone:
		AssertFail(fmt.Sprintf("TCP backend setup failed: %v", err))
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP backend")
	}
	AssertNil(conn.SetWriteDeadline(time.Now().Add(timeout)))
	_, err = io.Copy(conn, bytes.NewReader(payload))
	AssertNil(err)

	backend := connectProxyBackendEstablished(targetAddr)
	waitForConnectProxyAcceptedUpload(vpp, backend, len(payload), timeout)

	clientTransport := `(?m)\[T\][^\r\n]*->` + regexp.QuoteMeta(tcp.LocalAddr().String()) + `[ \t]`
	AssertNil(tcp.SetLinger(0))
	AssertNil(tcp.Close(), "reset the underlying TCP connection")
	queuedUpload := backend + `[ \t]+[0-9]+[ \t]+[1-9][0-9]*[ \t]*\r?$`
	Eventually(func() string { return vpp.Vppctl("show session verbose 1") }, timeout, 100*time.Millisecond).
		Should(And(Not(MatchRegexp(clientTransport)), Not(ContainSubstring("[H1]")), MatchRegexp(queuedUpload)),
			"the client transport and tunnel must retire while the backend still has queued bytes")
	close(releaseBackend)
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP backend result")
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP backend result")
	}
	Eventually(func() string { return vpp.Vppctl("show session") }, timeout, 100*time.Millisecond).
		Should(Equal(sessionBaseline), "only the original listeners should remain")
	Eventually(func() int { return proxyActiveFifos(vpp) }, timeout, 100*time.Millisecond).
		Should(Equal(fifoBaseline), "all tunnel FIFOs must be released")
}

func vppConnectProxyHttp1ClientDrain(s *VppProxySuite, useTLS bool) {
	const timeout = 30 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	// Exceed the target receive window and 64 KiB proxy FIFO while leaving
	// room for EOF to reach HTTP while the target is idle.
	payload := bytes.Repeat([]byte("client data before EOF"), 16<<10)
	proxyScheme := "http"
	if useTLS {
		proxyScheme = "https"
	}
	Log(vpp.Vppctl("test proxy server fifo-size 64k max-fifo-size 64k server-uri %s://%s", proxyScheme, proxyAddr))
	listenerSessions := vpp.Vppctl("show session")

	allowRead := make(chan struct{})
	readBufferSet := make(chan struct{})
	serverDone, serverReady, stopServer := runFinDrainTcpServer(targetAddr, timeout, func(ctx context.Context, conn *net.TCPConn) error {
		if err := conn.SetReadBuffer(32 << 10); err != nil {
			return err
		}
		close(readBufferSet)
		select {
		case <-allowRead:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := conn.SetReadBuffer(1 << 20); err != nil {
			return err
		}
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			return fmt.Errorf("read client payload through EOF: %w (received %d bytes)", err, len(got))
		}
		if !bytes.Equal(got, payload) {
			return fmt.Errorf("client payload mismatch: got %d bytes, expected %d", len(got), len(payload))
		}
		return nil
	})
	defer stopServer()
	<-serverReady
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP target setup failed")
	default:
	}

	raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	tcp := raw.(*net.TCPConn)
	defer tcp.Close()
	AssertNil(tcp.SetDeadline(time.Now().Add(timeout)))
	transportEOF := `(?m)\[T\][^\n]*->` + regexp.QuoteMeta(tcp.LocalAddr().String()) + `[ \t]+CLOSE_WAIT[ \t]+[1-9][0-9]*[ \t]+[0-9]+[ \t]*\r?$`
	var conn net.Conn = tcp
	closeWrite := tcp.CloseWrite
	if useTLS {
		secure := tls.Client(tlsCloseNotifyConn{tcp}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		AssertNil(secure.Handshake())
		conn = secure
		// Send close_notify while keeping the underlying TCP write side open.
		closeWrite = secure.CloseWrite
		transportEOF = `(?m)\[TLS\][^\n]*[ \t]CLOSING[ \t]+[1-9][0-9]*[ \t]+[0-9]+[ \t]*\r?$`
	}
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	AssertNil(err)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	AssertNil(err)
	AssertEqual("HTTP/1.1", response.Proto)
	AssertEqual(http.StatusOK, response.StatusCode)

	select {
	case <-readBufferSet:
	case err := <-serverDone:
		AssertNil(err, "set TCP target receive buffer")
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP target to accept")
	}
	AssertNil(tcp.SetWriteDeadline(time.Now().Add(timeout)))
	_, err = io.Copy(conn, bytes.NewReader(payload))
	AssertNil(err, "write tunnel payload")
	AssertNil(closeWrite(), "send client EOF")
	Eventually(func() string { return vpp.Vppctl("show session verbose 1") }, timeout, 100*time.Millisecond).
		Should(And(
			MatchRegexp(`\[H1\][^\n]*[ \t]TRANSPORT-CLOSED?[ \t]*[1-9][0-9]*[ \t]`),
			MatchRegexp(transportEOF),
		), "HTTP must observe EOF while both the app and transport RX FIFOs have queued data")
	close(allowRead)

	select {
	case err := <-serverDone:
		AssertNil(err, "backend must receive the full payload and EOF while client TCP remains open")
	case <-time.After(timeout):
		AssertFail("timed out waiting for the backend to receive EOF")
	}
	AssertNil(tcp.SetReadDeadline(time.Now().Add(timeout)))
	_, err = io.Copy(io.Discard, reader)
	AssertNil(err, "read through EOF from the proxy")
	AssertNil(tcp.Close())
	Eventually(func() string { return vpp.Vppctl("show session") }, timeout, 100*time.Millisecond).
		Should(Equal(listenerSessions), "only the proxy listeners should remain")
}

func vppConnectProxyHttp1FinDrain(s *VppProxySuite, useTLS bool) {
	const timeout = 30 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), strconv.Itoa(int(s.Ports.Proxy)))
	targetAddr := net.JoinHostPort(s.ServerAddr(), strconv.Itoa(int(s.Ports.Server)))
	payload := connectProxyFinDrainPayload()
	proxyScheme := "http"
	if useTLS {
		proxyScheme = "https"
	}
	// The entire payload fits in the proxy FIFO so the backend can send FIN
	// even when the client receive window and the transport TX FIFOs fill.
	Log(vpp.Vppctl("test proxy server fifo-size 4m max-fifo-size 4m server-uri %s://%s", proxyScheme, proxyAddr))
	listenerSessions := vpp.Vppctl("show session")

	connected := make(chan struct{})
	allowBackendRead := make(chan struct{})
	serverDone, serverReady, stopServer := runFinDrainTcpServerForServerHalfClose(targetAddr, payload, nil, timeout, func(ctx context.Context) error {
		select {
		case <-connected:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(timeout):
			return errors.New("timed out waiting for the CONNECT response")
		}
	}, allowBackendRead)
	defer stopServer()
	<-serverReady
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP target setup failed")
	default:
	}

	raw, err := net.DialTimeout("tcp", proxyAddr, timeout)
	AssertNil(err)
	tcp := raw.(*net.TCPConn)
	defer tcp.Close()
	AssertNil(tcp.SetReadBuffer(32 << 10))
	AssertNil(tcp.SetDeadline(time.Now().Add(timeout)))
	var conn net.Conn = tcp
	if useTLS {
		secure := tls.Client(tlsCloseNotifyConn{tcp}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		AssertNil(secure.Handshake())
		conn = secure
	}
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	AssertNil(err)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	AssertNil(err)
	AssertEqual("HTTP/1.1", response.Proto)
	AssertEqual(http.StatusOK, response.StatusCode)
	close(connected)

	// Keep the client idle until VPP receives the backend FIN and HTTP
	// records the shutdown with data still in its app TX FIFO.
	Eventually(func() string { return vpp.Vppctl("show session verbose 1") }, timeout, 100*time.Millisecond).
		Should(And(
			MatchRegexp(`(?m)\[T\][^\n]*->`+regexp.QuoteMeta(targetAddr)+`[ \t]+CLOSE_WAIT[ \t]`),
			MatchRegexp(`(?m)\[H1\][^\n]*APP-SHUTDOWN[ \t]+[0-9]+[ \t]+[1-9][0-9]*[ \t]*\r?$`),
		), "backend FIN must reach HTTP while tunnel TX is queued")
	AssertNil(tcp.SetReadBuffer(1 << 20))
	AssertNil(tcp.SetReadDeadline(time.Now().Add(timeout)))
	got, err := io.ReadAll(reader)
	AssertNil(err, "read tunnel payload through EOF")
	AssertEqual(len(payload), len(got), "tunnel payload length")
	AssertEqual(true, bytes.Equal(payload, got), "tunnel payload contents")

	AssertNil(conn.Close())
	close(allowBackendRead)
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP target exchange")
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP target to complete the exchange")
	}
	Eventually(func() string { return vpp.Vppctl("show session") }, timeout, 100*time.Millisecond).
		Should(Equal(listenerSessions), "only the proxy listeners should remain")
}

func VppConnectProxyHttp3EarlyDataTest(s *VppProxySuite) {
	vppConnectProxyHttp3EarlyData(s, []byte("early tunnel data"), false, "")
}

func VppConnectProxyHttp3EarlyDataAndFinTest(s *VppProxySuite) {
	logPath := startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
	vppConnectProxyHttp3EarlyData(s, []byte("early tunnel data before FIN"), true, logPath)
}

func VppConnectProxyHttp3EarlyFinTest(s *VppProxySuite) {
	vppConnectProxyHttp3EarlyData(s, nil, true, "")
}

func VppConnectProxyHttp3EarlyRejectTest(s *VppProxySuite) {
	const timeout = 15 * time.Second
	const window = 4 << 10 // The HTTP FIFO size sets the QUIC stream window.
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	Log(vpp.Vppctl("test proxy server server-uri https://%s http3", proxyAddr))
	unblock := BlockInterfaceEgress(s.Interfaces.Server.Host.Name())
	defer unblock()

	conn := H3ClientConnect(proxyAddr)
	defer conn.CloseWithError(0, "")
	control, err := conn.OpenUniStream()
	AssertNil(err)
	_, err = control.Write([]byte{0x00, 0x04, 0x00})
	AssertNil(err)
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetWriteDeadline(time.Now().Add(timeout)))
	headers := http3EarlyHeaders([]qpack.HeaderField{
		{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: targetAddr},
	})
	data := http3FinFrame(0, make([]byte, 3*window))
	first := window - len(headers)
	_, err = stream.Write(append(headers, data[:first]...))
	AssertNil(err)
	streamSession := http3QuicStreamSession(stream.StreamID())
	sessionDetails := func() string { return vpp.Vppctl("show session verbose 2") }
	Eventually(sessionDetails, timeout, 100*time.Millisecond).Should(And(
		ContainSubstring("req state: wait app reply"),
		WithTransform(streamSession, And(ContainSubstring(fmt.Sprintf("rcv-wnd %d ", window)),
			ContainSubstring(fmt.Sprintf("Rx fifo: cursize %d ", first)))),
	), "early CONNECT data must exhaust the QUIC window while the proxy is connecting")
	unblock()

	AssertNil(stream.SetReadDeadline(time.Now().Add(timeout)))
	AssertEmpty(http3ReadEarlyResponse(stream, "502"))
	// Consume multiple window updates after the response has closed its send side.
	AssertNil(stream.SetWriteDeadline(time.Now().Add(timeout)))
	_, err = stream.Write(data[first:])
	AssertNil(err, "the rejected upload must receive credit to reach FIN")
	AssertNil(stream.Close())
	Eventually(sessionDetails, timeout, 100*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		WithTransform(streamSession, BeEmpty()),
	), "the rejected QUIC stream must close after the client sends FIN")

	sibling, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(sibling.SetDeadline(time.Now().Add(timeout)))
	_, err = sibling.Write(http3EarlyHeaders([]qpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: proxyAddr}, {Name: ":path", Value: "/"},
	}))
	AssertNil(err)
	http3CloseRequest(sibling, http3.ErrCodeNoError)
	AssertEmpty(http3ReadEarlyResponse(sibling, "400"), "a sibling request must complete on the same QUIC connection")
}

func vppConnectProxyHttp3EarlyData(s *VppProxySuite, payload []byte, earlyFin bool, logPath string) {
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	options := ""
	if logPath != "" {
		options = " access-log"
	}
	AssertEmpty(vpp.Vppctl("test proxy server server-uri https://%s http3%s", proxyAddr, options))

	targetAddr, err := net.ResolveTCPAddr("tcp4", net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server)))
	AssertNil(err)
	listener, err := net.ListenTCP("tcp4", targetAddr)
	AssertNil(err)
	defer listener.Close()

	unblock := BlockInterfaceEgress(s.Interfaces.Server.Host.Name())
	defer unblock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, proxyAddr,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	AssertNil(err)
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{}).NewClientConn(conn)
	stream, err := client.OpenRequestStream(ctx)
	AssertNil(err)
	AssertNil(stream.SetWriteDeadline(time.Now().Add(timeout)))
	req, err := http.NewRequest(http.MethodConnect, "https://"+targetAddr.String(), nil)
	AssertNil(err)
	AssertNil(stream.SendRequestHeader(req))
	queued := 0
	if len(payload) != 0 {
		n, err := stream.Write(payload)
		AssertNil(err)
		AssertEqual(len(payload), n)
		queued = len(http3FinFrame(0, payload))
	}
	streamState := "ESTABLISHED"
	if earlyFin {
		AssertNil(stream.Close())
		streamState = "CLOSING"
	}

	// Only this connection has a request stream. CLOSING on its QUIC session
	// confirms VPP has received FIN and all bytes preceding it.
	Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, timeout, 100*time.Millisecond).
		Should(And(
			ContainSubstring("req state: wait app reply"),
			WithTransform(http3QuicStreamSession(stream.StreamID()), And(
				MatchRegexp(`^[^\r\n]*\b`+streamState+`\b`),
				ContainSubstring(fmt.Sprintf("Rx fifo: cursize %d ", queued)),
			)),
		), "early tunnel input must remain in QUIC while CONNECT is pending")
	unblock()

	AssertNil(stream.SetReadDeadline(time.Now().Add(timeout)))
	resp, err := stream.ReadResponse()
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	AssertNil(listener.SetDeadline(time.Now().Add(timeout)))
	backend, err := listener.AcceptTCP()
	AssertNil(err)
	defer backend.Close()
	AssertNil(backend.SetReadDeadline(time.Now().Add(timeout)))
	got := make([]byte, len(payload))
	_, err = io.ReadFull(backend, got)
	AssertNil(err, "the backend must receive the early payload without another client write")
	AssertEqual(string(payload), string(got))
	if !earlyFin {
		AssertNil(stream.Close())
	}
	n, err := backend.Read(make([]byte, 1))
	AssertEqual(0, n, "the backend must receive exactly the early payload")
	AssertEqual(io.EOF, err, "the backend must receive FIN after the payload")
	if logPath != "" {
		sendConnectAccessLogReply(backend, timeout)
		AssertNil(stream.SetReadDeadline(time.Now().Add(timeout)))
		reply, err := io.ReadAll(stream)
		AssertNil(err)
		AssertEqual(connectAccessLogReply, string(reply))
		record := awaitHttpAccessLogRecords(logPath, 1)[0]
		checkHttpAccessLogRecord(record, http3AccessLogPeer(conn, s.ClientAddr()), uint64(stream.StreamID()),
			"HTTP/3", http.MethodConnect, targetAddr.String(), http.StatusOK, "completed")
		checkHttpAccessLogBodyBytes(record, len(payload), len(connectAccessLogReply))
	}
}

func VppConnectProxyHttp3CancelDrainTest(s *VppProxySuite) {
	vppConnectProxyHttp3Reset(s, false, proxyResetBackendDrain)
}

func VppConnectProxyHttp3StopSendingDrainTest(s *VppProxySuite) {
	vppConnectProxyHttp3Reset(s, true, proxyResetBackendDrain)
}

func VppConnectProxyHttp3CancelCleanupTest(s *VppProxySuite) {
	vppConnectProxyHttp3Reset(s, false, proxyResetBackendClose)
}

func vppConnectProxyHttp3Reset(s *VppProxySuite, stopSending bool, action proxyResetBackendAction) {
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	var logPath, options string
	if stopSending {
		logPath = startHttpAccessLogSink(s.Containers.VppProxy, s.GeneratePort())
		options = " access-log"
	}
	AssertEmpty(vpp.Vppctl("test proxy server fifo-size 512k max-fifo-size 512k server-uri https://%s http3%s", proxyAddr, options))
	checkCleanup := quicCleanupCheck(timeout, vpp)
	sessionBaseline, fifoBaseline := vpp.Vppctl("show session"), proxyActiveFifos(vpp)
	payload := connectProxyResetPayload()
	backendReady, releaseBackend, serverDone, stopServer := runConnectProxyResetBackend(targetAddr, timeout, payload, action)
	defer stopServer()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	conn, err := quic.DialAddr(ctx, proxyAddr,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	cancel()
	AssertNil(err)
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{}).NewClientConn(conn)
	ctx, cancel = context.WithTimeout(context.Background(), timeout)
	stream, err := client.OpenRequestStream(ctx)
	defer cancel()
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(timeout)))
	req, err := http.NewRequest(http.MethodConnect, "https://"+targetAddr, nil)
	AssertNil(err)
	AssertNil(stream.SendRequestHeader(req))
	resp, err := stream.ReadResponse()
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	select {
	case <-backendReady:
	case err := <-serverDone:
		AssertFail(fmt.Sprintf("TCP backend setup failed: %v", err))
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP backend")
	}
	AssertNil(stream.SetWriteDeadline(time.Now().Add(timeout)))
	n, err := stream.Write(payload)
	AssertNil(err)
	AssertEqual(len(payload), n)
	backend := connectProxyBackendEstablished(targetAddr)
	waitForConnectProxyAcceptedUpload(vpp, backend, len(payload), timeout)

	if stopSending {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	} else {
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}
	queuedUpload := backend + connectProxyBackendUploadDetails + `[1-9][0-9]* `
	Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, timeout, 100*time.Millisecond).
		Should(And(
			Not(ContainSubstring("Verbose output suppressed")),
			WithTransform(http3QuicStreamSession(stream.StreamID()), BeEmpty()),
			WithTransform(func(output string) int { return strings.Count(output, "[H3]") }, Equal(1)),
			MatchRegexp(queuedUpload),
		), "the HTTP/3 request and QUIC stream must retire while the backend still has queued bytes")
	close(releaseBackend)

	if stopSending {
		stopCtx, cancelStop := context.WithTimeout(stream.Context(), timeout)
		defer cancelStop()
		<-stopCtx.Done()
		AssertMatchError(context.Cause(stopCtx), &quic.StreamError{
			StreamID:  stream.StreamID(),
			ErrorCode: quic.StreamErrorCode(http3.ErrCodeRequestCanceled),
			Remote:    true,
		}, "expected STOP_SENDING with H3_REQUEST_CANCELLED")
		record := awaitHttpAccessLogRecords(logPath, 1)[0]
		checkHttpAccessLogRecord(record, http3AccessLogPeer(conn, s.ClientAddr()), uint64(stream.StreamID()),
			"HTTP/3", http.MethodConnect, targetAddr, http.StatusOK, "aborted")
		checkHttpAccessLogBodyBytes(record, len(payload), 0)
	} else {
		AssertNil(stream.SetReadDeadline(time.Now().Add(timeout)))
		_, err = stream.Read(make([]byte, 1))
		var streamErr *quic.StreamError
		Expect(errors.As(err, &streamErr)).To(BeTrue(), "the proxy must reset the response, got %v", err)
		AssertEqual(true, streamErr.Remote)
		AssertEqual(stream.StreamID(), streamErr.StreamID)
	}

	ctx, cancelSibling := context.WithTimeout(context.Background(), timeout)
	defer cancelSibling()
	sibling, err := client.OpenRequestStream(ctx)
	AssertNil(err)
	AssertNil(sibling.SetDeadline(time.Now().Add(timeout)))
	req, err = http.NewRequest(http.MethodGet, "https://"+proxyAddr, nil)
	AssertNil(err)
	AssertNil(sibling.SendRequestHeader(req))
	AssertNil(sibling.Close())
	resp, err = sibling.ReadResponse()
	AssertNil(err, "a sibling stream must still work")
	AssertHttpStatus(resp, http.StatusBadRequest)
	AssertNil(resp.Body.Close())

	select {
	case err := <-serverDone:
		AssertNil(err, "TCP backend result")
	case <-time.After(timeout):
		AssertFail("timed out waiting for the TCP backend result")
	}
	AssertNil(conn.CloseWithError(0, ""))
	checkCleanup()
	Eventually(func() string { return vpp.Vppctl("show session") }, timeout, 100*time.Millisecond).
		Should(Equal(sessionBaseline), "only the original listeners should remain")
	Eventually(func() int { return proxyActiveFifos(vpp) }, timeout, 100*time.Millisecond).
		Should(Equal(fifoBaseline), "all tunnel FIFOs must be released")
}

func VppConnectProxyHttp3CloseAfterShutdownTest(s *VppProxySuite) {
	if s.CpusPerVppContainer != 1 {
		s.Skip("clear session requires the tunnel to run on the main thread")
	}
	const timeout = 15 * time.Second
	vpp := s.Containers.VppProxy.VppInstance
	proxyAddr := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddr := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	Log(vpp.Vppctl("test proxy server server-uri https://%s http3", proxyAddr))
	checkCleanup := quicCleanupCheck(timeout, vpp)
	sessionCounts := func() string { return vpp.Vppctl("show session") }
	sessionDetails := func() string { return vpp.Vppctl("show session verbose 2") }
	listenerSessions := sessionCounts()

	dialCtx, cancelDial := context.WithTimeout(context.Background(), timeout)
	defer cancelDial()
	conn, err := quic.DialAddr(dialCtx, proxyAddr, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}, nil)
	AssertNil(err)
	defer conn.CloseWithError(0, "")

	client := (&http3.Transport{}).NewClientConn(conn)
	Eventually(sessionDetails, timeout, 100*time.Millisecond).
		Should(ContainSubstring("peer_ctrl_stream hc_index "), "the proxy must register the client's control stream before the CONNECT")
	parentSessions := sessionCounts()
	streamCtx, cancelStream := context.WithTimeout(context.Background(), timeout)
	defer cancelStream()
	stream, err := client.OpenRequestStream(streamCtx)
	AssertNil(err)
	req, err := http.NewRequest(http.MethodConnect, "https://"+targetAddr, nil)
	AssertNil(err)

	const payload = "response before write shutdown"
	serverDone, serverReady, stopServer := runFinDrainTcpServer(targetAddr, timeout, func(_ context.Context, conn *net.TCPConn) error {
		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, payload); err != nil {
			return err
		}
		if err := conn.CloseWrite(); err != nil {
			return err
		}
		_, err := io.Copy(io.Discard, conn)
		return err
	})
	defer stopServer()
	<-serverReady
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP target setup failed")
	default:
	}

	AssertNil(stream.SetReadDeadline(time.Now().Add(timeout)))
	AssertNil(stream.SendRequestHeader(req))
	resp, err := stream.ReadResponse()
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)
	body, err := io.ReadAll(stream)
	AssertNil(err, "read the response and FIN")
	AssertEqual(string(body), payload)

	// Keep the client's write side open until the proxy requests full close.
	halfClosed := regexp.MustCompile(`(?m)^\[(\d+):(\d+)\]\[H3\][^\r\n]*\bHALF-CLOSED\b`)
	details := sessionDetails()
	match := halfClosed.FindStringSubmatch(details)
	Expect(match).To(HaveLen(3), "%s", details)
	AssertNil(context.Cause(stream.Context()), "the tunnel send side must still be open")
	closeCtx, cancelClose := context.WithTimeout(context.Background(), timeout)
	defer cancelClose()
	output, err := vpp.VppctlContext(closeCtx, "clear session thread %s session %s", match[1], match[2])
	AssertNil(err, "request full close of the half-closed tunnel")
	AssertEmpty(strings.TrimSpace(output))

	Eventually(func() error { return context.Cause(stream.Context()) }, timeout).Should(MatchError(&quic.StreamError{
		StreamID:  stream.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError),
		Remote:    true,
	}), "full close must cancel the remaining receive side")
	Eventually(serverDone, timeout).Should(Receive(Succeed()), "the TCP backend must see EOF")
	Eventually(sessionDetails, timeout, 100*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		WithTransform(http3QuicStreamSession(stream.StreamID()), BeEmpty()),
		WithTransform(func(output string) int { return strings.Count(output, "[H3]") }, Equal(1)),
	), "only the HTTP/3 connection should remain after the tunnel is closed")
	Eventually(sessionCounts, timeout, 100*time.Millisecond).
		Should(Equal(parentSessions), "all tunnel session records must be freed while the HTTP/3 connection is open")
	AssertNil(context.Cause(conn.Context()), "the HTTP/3 connection must survive tunnel close")
	AssertNil(conn.CloseWithError(0, ""))
	checkCleanup()
	Eventually(sessionCounts, timeout, 100*time.Millisecond).
		Should(Equal(listenerSessions), "only the proxy listeners should remain")
}

func VppConnectProxyHttp3StopSendingAfterFinMWTest(s *VppProxySuite) {
	s.CpusPerVppContainer = 3
	var tcpConfig Stanza
	tcpConfig.NewStanza("tcp").Append("closewait-time 60").Close()
	s.SetupTest(tcpConfig)
	vpp := s.Containers.VppProxy.VppInstance
	const timeout = 10 * time.Second

	proxyAddress := net.JoinHostPort(s.VppProxyAddr(), fmt.Sprint(s.Ports.Proxy))
	targetAddress := net.JoinHostPort(s.ServerAddr(), fmt.Sprint(s.Ports.Server))
	Log(vpp.Vppctl("test proxy server fifo-size 64k max-fifo-size 64k server-uri https://" + proxyAddress + " http3"))
	checkCleanup := quicCleanupCheck(timeout, vpp)
	listenerSessions := vpp.Vppctl("show session")

	payload := bytes.Repeat([]byte("stop-sending-after-fin"), 2048)
	serverDone, serverReady, stopServer := runFinDrainTcpServer(targetAddress, timeout, func(_ context.Context, conn *net.TCPConn) error {
		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		if _, err := io.Copy(conn, bytes.NewReader(payload)); err != nil {
			return err
		}
		return conn.CloseWrite()
	})
	defer stopServer()
	<-serverReady
	select {
	case err := <-serverDone:
		AssertNil(err, "TCP target setup failed")
	default:
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resets := make(chan qlog.ResetStreamFrame, 1)
	conn, err := quic.DialAddr(ctx, proxyAddress,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{
			InitialStreamReceiveWindow: 4096,
			MaxStreamReceiveWindow:     4096,
			KeepAlivePeriod:            time.Second,
			Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
				return http3TraceFunc(func(event qlogwriter.Event) {
					packet, ok := event.(qlog.PacketReceived)
					if !ok {
						return
					}
					for _, frame := range packet.Frames {
						if reset, ok := frame.Frame.(*qlog.ResetStreamFrame); ok {
							select {
							case resets <- *reset:
							default:
							}
						}
					}
				})
			},
		})
	AssertNil(err)
	defer conn.CloseWithError(0, "")

	client := (&http3.Transport{}).NewClientConn(conn)
	stream, err := client.OpenRequestStream(ctx)
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(timeout)))
	req, err := http.NewRequest(http.MethodConnect, "https://"+targetAddress, nil)
	AssertNil(err)
	AssertNil(stream.SendRequestHeader(req))
	resp, err := stream.ReadResponse()
	AssertNil(err)
	AssertHttpStatus(resp, http.StatusOK)

	sessionDetails := func() string { return vpp.Vppctl("show session verbose 2") }
	streamState := http3QuicStreamSession(stream.StreamID())
	Eventually(sessionDetails, timeout, 100*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		WithTransform(streamState, And(
			MatchRegexp(`(?m)^ +app-tx-closed yes\b`),
			MatchRegexp(`(?m)^ +pending-ranges \[`),
		)),
	), "quic must receive half-close from app while data is pending")
	Log(streamState(sessionDetails()))

	select {
	case err := <-serverDone:
		AssertNil(err, "TCP target failed to send data and FIN")
	case <-time.After(timeout):
		AssertFail("TCP target did not finish sending data and FIN")
	}

	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	// CancelRead ends the local receive side before the peer responds. Use the
	// packet trace to verify the peer's RESET_STREAM and its error code.
	var reset qlog.ResetStreamFrame
	Eventually(resets, timeout).Should(Receive(&reset), "STOP_SENDING must elicit RESET_STREAM")
	AssertEqual(stream.StreamID(), reset.StreamID)
	AssertEqual(quic.StreamErrorCode(http3.ErrCodeRequestCanceled), reset.ErrorCode)
	AssertNil(stream.Close())

	Eventually(sessionDetails, timeout, 100*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		WithTransform(streamState, BeEmpty()),
		WithTransform(func(output string) int { return strings.Count(output, "[H3]") }, Equal(1)),
	), "only the HTTP/3 connection should remain after the request stream closes")
	AssertNil(context.Cause(conn.Context()), "h3 connection must stay open during stream cleanup")
	AssertNil(conn.CloseWithError(0, ""))
	checkCleanup()
	Eventually(func() string { return vpp.Vppctl("show session") }, timeout, 100*time.Millisecond).
		Should(Equal(listenerSessions), "only the proxy listeners should remain")
}
