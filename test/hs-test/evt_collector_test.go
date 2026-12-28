/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func init() {
	RegisterVethsSuite("VethsSuiteEvtCollector", EvtCollectorSinkTest)
	RegisterHttp1Suite("Http1SuiteAccessLog", HttpAccessLogKeepAliveTest, HttpAccessLogRejectedUpgradeTest,
		HttpAccessLogAbortTest, HttpAccessLogTimeoutTest, HttpAccessLogBackpressureTest, HttpAccessLogListenerFilterTest)
	RegisterH2Tests(Http2AccessLogMultiplexingTest, Http2AccessLogEarlyResponseTest,
		Http2AccessLogPeerFinTest, Http2AccessLogTimeoutTest, Http2AccessLogTlsListenerFilterTest)
	RegisterH3Tests(Http3AccessLogMultiplexingTest, Http3AccessLogEarlyResponseTest, Http3AccessLogStreamAbortTest,
		Http3AccessLogConnectionAbortTest, Http3AccessLogListenerFilterTest)
	var peerFinConfig Stanza
	peerFinConfig.NewStanza("tcp").Append("closewait-time 30").Close()
	SetHttp2TestStartupConfig(peerFinConfig, Http2AccessLogPeerFinTest)
	var accessLogConfig Stanza
	accessLogConfig.NewStanza("http").Append("access-log-backlog-limit 8").Close()
	SetHttp1TestStartupConfig(accessLogConfig, HttpAccessLogBackpressureTest)
}

// EvtCollectorSinkTest validates the end-to-end app eventing pipeline:
//
//  1. evt_collector_sink (VCL app) runs in the server-app container, connected
//     to server VPP.  It listens for incoming connections from the evt-collector.
//  2. server VPP runs the built-in vperf server and the app-evt-collector, which
//     connects to the sink and pushes per-session TCP stats when sessions close.
//  3. Client VPP runs vperf client to generate traffic.
//  4. The sink is paused until its FIFO fills, then resumed.  All queued stats
//     must drain without another session event to retry the send.
//  5. The collector is deleted and must no longer appear in show output.
func EvtCollectorSinkTest(s *VethsSuite) {
	s.SetupAppContainers()

	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance

	sinkAddr := s.Interfaces.Server.Ip4AddressString()
	sinkPort := s.Ports.Port1
	vperfAddr := s.Interfaces.Server.Ip4AddressString()
	vperfPort := s.Ports.Port2

	/* Write VCL config for the sink process (runs against server VPP) */
	srvAppCont := s.Containers.ServerApp
	createSmallFifoVclConfig(s.Containers.ServerVpp)
	srvAppCont.AddEnvVar("VCL_CONFIG",
		s.Containers.ServerVpp.GetContainerWorkDir()+"/vcl.conf")

	/* Run the sink as a background process */
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	sinkCmd := "sh -c 'echo $$ > /tmp/evt-collector-sink.pid; exec evt_collector_sink " +
		sinkAddr + " " + sinkPort + "'"
	Log(sinkCmd)

	sinkOut := ""
	sinkErr := ""
	wg.Go(func() {
		defer GinkgoRecover()
		var oErr string
		sinkOut, oErr, _ = srvAppCont.ExecLineBuffered(ctx, true, sinkCmd)
		sinkErr = oErr
	})

	/* Wait for the sink to register with VPP */
	serverVpp.WaitForApp("evt-collector-sink", 5)

	/* Enable app eventing on the server VPP */
	o := serverVpp.Vppctl("app evt-collector enable fifo-size 64k")
	Log(o)

	/* Wait until the sink's session listener appears in VPP, then add the
	 * collector URI.  WaitForApp only guarantees vppcom_app_create completed;
	 * vppcom_session_listen fires shortly after.  Retry the add until the
	 * collector's session_map becomes non-zero (connection established). */
	o = serverVpp.Vppctl("app evt-collector add uri tcp://%s/%s",
		sinkAddr, sinkPort)
	Log(o)
	for range 10 {
		time.Sleep(500 * time.Millisecond)
		o = serverVpp.Vppctl("show app evt-collector")
		if strings.Contains(o, "is ready: 1") {
			break
		}
		/* Listener may not have been ready yet — retry the add */
		o = serverVpp.Vppctl("app evt-collector del uri tcp://%s/%s",
			sinkAddr, sinkPort)
		o = serverVpp.Vppctl("app evt-collector add uri tcp://%s/%s",
			sinkAddr, sinkPort)
		Log("retried add uri: " + o)
	}
	o = serverVpp.Vppctl("show app evt-collector")
	Log("evt-collector state:\n" + o)
	AssertContains(o, "is ready: 1")

	/* Start the vperf server on the server VPP */
	o = serverVpp.Vppctl("vperf server uri tcp://%s/%s", vperfAddr, vperfPort)
	Log(o)

	/* Attach vperf_server to the collector */
	o = serverVpp.Vppctl("app evt-collector app vperf_srv_builtin")
	Log(o)

	/* Stop sink reads and generate enough records to fill its receive FIFO. */
	o, err := srvAppCont.Exec(false,
		"sh -c 'kill -STOP $(cat /tmp/evt-collector-sink.pid)'")
	AssertNil(err, o)

	const backpressuredSessions = 512
	o = clientVpp.Vppctl("vperf client nclients %d bytes 1024"+
		" syn-timeout 10 test-timeout 30"+
		" uri tcp://%s/%s", backpressuredSessions, vperfAddr, vperfPort)
	Log(o)
	AssertNotContains(o, "failed:")

	/* Resume reads.  The dequeue notification must flush any collector backlog
	 * left after the FIFO filled, without another session event. */
	o, err = srvAppCont.Exec(false,
		"sh -c 'kill -CONT $(cat /tmp/evt-collector-sink.pid)'")
	AssertNil(err, o)

	o = serverVpp.Vppctl("show app evt-collector")
	Log("evt-collector state after vperf run:\n" + o)

	/* Give the dequeue notification time to flush, then stop the sink. */
	time.Sleep(time.Second)
	cancel()
	wg.Wait()

	Log("sink stdout:\n" + sinkOut)
	Log("sink stderr:\n" + sinkErr)

	/* Every evt-collector stat line must carry is_ip4=1 and proto=0 */
	var statLines []string
	for l := range strings.SplitSeq(sinkOut, "\n") {
		if strings.HasPrefix(l, "[tcp]") || strings.HasPrefix(l, "[udp]") {
			statLines = append(statLines, l)
		}
	}
	AssertGreaterEqual(uint64(len(statLines)), uint64(backpressuredSessions),
		"collector did not flush all backpressured records")
	for _, l := range statLines {
		AssertContains(l, "is_ip4=1")
		AssertContains(l, "proto=0")
	}

	/* Exercise the collector delete API — the entry must disappear */
	o = serverVpp.Vppctl("app evt-collector del uri tcp://%s/%s",
		sinkAddr, sinkPort)
	Log("del collector: " + o)
	o = serverVpp.Vppctl("show app evt-collector")
	Log("evt-collector state after del:\n" + o)
	AssertNotContains(o, "is ready:")
}

const httpAccessLogSinkPIDFile = "http-access-sink.pid"

func startHttpAccessLogSink(container *Container, port string) string {
	GinkgoHelper()
	vpp := container.VppInstance
	const logName = "http-access-sink.log"
	logPath := filepath.Join(container.GetHostWorkDir(), logName)
	workDir := container.GetContainerWorkDir()

	createSmallFifoVclConfig(container)
	container.ExecServer(false,
		`sh -c 'echo $$ >"%s/%s"; VCL_CONFIG="%s/vcl.conf" exec evt_collector_sink 127.0.0.1 %s >"%s/%s" 2>&1'`,
		workDir, httpAccessLogSinkPIDFile, workDir, port, workDir, logName)
	DeferCleanup(func() {
		if CurrentSpecReport().Failed() {
			output, _ := os.ReadFile(logPath)
			Log("access log sink output:\n%s", output)
		}
	})
	Eventually(func() (string, error) {
		output, err := os.ReadFile(logPath)
		return string(output), err
	}, defaultHttpTimeout, 50*time.Millisecond).Should(
		ContainSubstring("evt-collector-sink: listening on 127.0.0.1:" + port))
	AssertEmpty(vpp.Vppctl("app evt-collector enable fifo-size 64k"))
	AssertEmpty(vpp.Vppctl("app evt-collector add uri tcp://127.0.0.1/%s", port))
	awaitHTTP1CLI(vpp, defaultHttpTimeout, ContainSubstring("is ready: 1"), "show app evt-collector")
	return logPath
}

func awaitHttpAccessLogRecords(logPath string, count int) []string {
	GinkgoHelper()
	var records []string
	Eventually(func(g Gomega) {
		output, err := os.ReadFile(logPath)
		g.Expect(err).NotTo(HaveOccurred())
		lines := strings.Split(string(output), "\n")
		records = records[:0]
		for _, line := range lines[:len(lines)-1] {
			if strings.HasPrefix(line, "[http] ") {
				records = append(records, line)
			}
		}
		g.Expect(records).To(HaveLen(count), "sink output:\n%s", output)
	}, defaultHttpTimeout, 50*time.Millisecond).Should(Succeed())
	return records
}

func checkHttpAccessLogRecord(line string, peer netip.AddrPort, requestID uint64, version, method, target string, status int, outcome string) uint64 {
	GinkgoHelper()
	var connectionID uint64
	_, err := fmt.Sscanf(line, "[http] connection_id=%d", &connectionID)
	AssertNil(err, line)
	AssertNotEqual(uint64(0), connectionID, line)
	Expect(line).To(MatchRegexp(`^\[http\] connection_id=%d request_id=%d peer_ip=%s peer_port=%d `+
		`version=%s method=%s target="%s" status=%d duration_us=[0-9]+ outcome=%s target_truncated=0 `+
		`request_body_bytes=[0-9]+ response_body_bytes=[0-9]+$`,
		connectionID, requestID, regexp.QuoteMeta(peer.Addr().Unmap().String()), peer.Port(), regexp.QuoteMeta(version),
		method, regexp.QuoteMeta(target), status, outcome))
	return connectionID
}

func checkHttpAccessLogBodyBytes(line string, requestBytes, responseBytes int) {
	GinkgoHelper()
	Expect(line).To(HaveSuffix(fmt.Sprintf(" request_body_bytes=%d response_body_bytes=%d", requestBytes, responseBytes)))
}

func checkHttpAccessLogCapsuleFormat(line, format string) string {
	GinkgoHelper()
	suffix := " udp_capsule_format=" + format
	Expect(line).To(HaveSuffix(suffix))
	return strings.TrimSuffix(line, suffix)
}

func httpAccessLogGet(conn net.Conn, reader *bufio.Reader, address, target, body string) {
	GinkgoHelper()
	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, address)
	AssertNil(err)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	AssertNil(err)
	defer resp.Body.Close()
	AssertHttpStatus(resp, http.StatusOK)
	AssertEqual(false, resp.Close)
	AssertHttpBody(resp, body)
}

func HttpAccessLogKeepAliveTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	const firstBody, secondBody = "first response", "second response"
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+"/first.txt", firstBody))
	AssertNil(vpp.Container.CreateFile(wwwRootPath+"/second.txt", secondBody))
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s www-root %s access-log", address, wwwRootPath))

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	peer := conn.LocalAddr().(*net.TCPAddr).AddrPort()

	httpAccessLogGet(conn, reader, address, "/first.txt?key=value", firstBody)
	first := awaitHttpAccessLogRecords(logPath, 1)[0]
	Log(first)
	connectionID := checkHttpAccessLogRecord(first, peer, 1, "HTTP/1", http.MethodGet, "/first.txt", http.StatusOK, "completed")
	checkHttpAccessLogBodyBytes(first, 0, len(firstBody))

	httpAccessLogGet(conn, reader, address, "/second.txt", secondBody)
	second := awaitHttpAccessLogRecords(logPath, 2)[1]
	Log(second)
	AssertEqual(connectionID, checkHttpAccessLogRecord(second, peer, 2, "HTTP/1", http.MethodGet, "/second.txt", http.StatusOK, "completed"))
	checkHttpAccessLogBodyBytes(second, 0, len(secondBody))

	AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "GET /first.txt HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n", address)
	AssertNil(err)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	AssertNil(err)
	defer resp.Body.Close()
	AssertHttpStatus(resp, http.StatusOK)
	AssertHttpBody(resp, firstBody)
	third := awaitHttpAccessLogRecords(logPath, 3)[2]
	AssertEqual(connectionID, checkHttpAccessLogRecord(third, peer, 3, "HTTP/1", http.MethodGet, "/first.txt", http.StatusOK, "completed"))
	checkHttpAccessLogBodyBytes(third, len("abcde"), len(firstBody))
}

func HttpAccessLogRejectedUpgradeTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("test proxy server server-uri http://%s access-log", address))

	rejectUpgrade := func(upgrade string, count int) (*net.TCPConn, uint64) {
		GinkgoHelper()
		raw, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
		AssertNil(err)
		conn := raw.(*net.TCPConn)
		DeferCleanup(func() { conn.Close() })
		target := "/invalid/" + upgrade
		AssertNil(conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		_, err = fmt.Fprintf(conn, "GET %s?key=value HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", target, address, upgrade)
		AssertNil(err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		AssertNil(err)
		defer resp.Body.Close()
		AssertHttpStatus(resp, http.StatusBadRequest)
		AssertEqual(false, resp.Close)
		AssertHttpBody(resp, "")

		record := awaitHttpAccessLogRecords(logPath, count)[count-1]
		if upgrade == "connect-udp" {
			record = checkHttpAccessLogCapsuleFormat(record, "rfc9297")
		}
		id := checkHttpAccessLogRecord(record, conn.LocalAddr().(*net.TCPAddr).AddrPort(), 1, "HTTP/1", http.MethodGet, target,
			http.StatusBadRequest, "completed")
		checkHttpAccessLogBodyBytes(record, 0, 0)
		return conn, id
	}
	// The built-in proxy processes one upgrade per connection.
	rejectUpgrade("websocket", 1)
	rejectUpgrade("connect-ip", 2)
	conn, connectionID := rejectUpgrade("connect-udp", 3)
	peer := conn.LocalAddr().(*net.TCPAddr).AddrPort()

	const body = "data"
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err := fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", address, len(body), body)
	AssertNil(err)
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(func(stats string) int {
		return HttpStatTotal(stats, "request body bytes received")
	}, Equal(len(body))), "show http stats version 1")
	// Reset the connection to retire the POST, which the CONNECT proxy cannot serve.
	AssertNil(conn.SetLinger(0))
	AssertNil(conn.Close())

	post := awaitHttpAccessLogRecords(logPath, 4)[3]
	AssertEqual(connectionID, checkHttpAccessLogRecord(post, peer, 2, "HTTP/1", http.MethodPost, "/upload", 0, "aborted"))
	checkHttpAccessLogBodyBytes(post, len(body), 0)
}

func Http2AccessLogMultiplexingTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	const window = 1024
	const filePath, missingPath = "/reply.txt", "/missing.txt"
	body := strings.Repeat("x", 2*window)
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+filePath, body))
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s www-root %s access-log", address, wwwRootPath))
	listeners := vpp.Vppctl("show app http_static_server listeners")
	listener := regexp.MustCompile(`(?m)^\[0:([0-9]+)\]\[H\]`).FindStringSubmatch(listeners)
	Expect(listener).To(HaveLen(2), "listeners:\n%s", listeners)
	AssertEmpty(vpp.Vppctl("app evt-collector add app http_static_server listener %s", listener[1]))

	p := http2RxConnect(address, http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
	defer p.conn.Close()
	peer := p.conn.LocalAddr().(*net.TCPAddr).AddrPort()
	fields := http2RxRequest(address, http.MethodGet)
	fields[3].Value = filePath + "?key=value"
	AssertNil(p.headers(1, fields, true, false))
	headers, err := p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(1), headers.StreamID)
	AssertEqual("200", headers.PseudoValue("status"))
	AssertNil(http2TxReadPrefix(p, 1, body[:window]))

	// Stream 1 has exhausted its window. A headers-only reply can still finish on stream 3.
	fields[3].Value = missingPath
	AssertNil(p.headers(3, fields, false, true))
	AssertNil(p.data(3, []byte("streaming"), true, 7))
	reply, status, err := p.response(3)
	AssertNil(err)
	AssertEqual("404", status)
	AssertEmpty(reply)
	first := awaitHttpAccessLogRecords(logPath, 1)[0]
	Log(first)
	connectionID := checkHttpAccessLogRecord(first, peer, 3, "HTTP/2", http.MethodGet, missingPath, http.StatusNotFound, "completed")
	checkHttpAccessLogBodyBytes(first, len("streaming"), 0)

	AssertNil(p.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	AssertNil(p.framer.WriteWindowUpdate(1, window))
	reply, _, err = http2TxReadBody(p, 1, window, false)
	AssertNil(err)
	AssertEqual(body[window:], string(reply))
	second := awaitHttpAccessLogRecords(logPath, 2)[1]
	Log(second)
	AssertEqual(connectionID, checkHttpAccessLogRecord(second, peer, 1, "HTTP/2", http.MethodGet, filePath, http.StatusOK, "completed"))
	checkHttpAccessLogBodyBytes(second, 0, len(body))

	AssertNil(p.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	fields[3].Value = filePath
	AssertNil(p.headers(5, fields, true, false))
	headers, err = p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(5), headers.StreamID)
	AssertEqual("200", headers.PseudoValue("status"))
	AssertNil(http2TxReadPrefix(p, 5, body[:window]))
	AssertNil(p.framer.WriteRSTStream(5, http2.ErrCodeCancel))
	AssertNil(p.framer.WriteRSTStream(5, http2.ErrCodeCancel))

	// The next stream proves the resets have been processed on the live connection.
	fields[3].Value = missingPath
	AssertNil(p.headers(7, fields, true, false))
	_, status, err = p.response(7)
	AssertNil(err)
	AssertEqual("404", status)
	records := awaitHttpAccessLogRecords(logPath, 4)
	Log(records[2])
	Log(records[3])
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[2], peer, 5, "HTTP/2", http.MethodGet, filePath, http.StatusOK, "aborted"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[3], peer, 7, "HTTP/2", http.MethodGet, missingPath, http.StatusNotFound, "completed"))
	checkHttpAccessLogBodyBytes(records[2], 0, window)
	checkHttpAccessLogBodyBytes(records[3], 0, 0)
}

func http3AccessLogConnect(s *Http3Suite, address string) (*quic.Conn, netip.AddrPort) {
	GinkgoHelper()
	conn := http3StreamingTxConnect(address)
	DeferCleanup(func() { conn.CloseWithError(0, "") })
	return conn, http3AccessLogPeer(conn, s.HostAddr())
}

func http3AccessLogPeer(conn *quic.Conn, clientAddress string) netip.AddrPort {
	// DialAddr uses a wildcard UDP socket. The fixture supplies the source IP.
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	return netip.AddrPortFrom(netip.MustParseAddr(clientAddress), port)
}

func http3AccessLogGet(conn *quic.Conn, path string) *quic.Stream {
	GinkgoHelper()
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = stream.Write(http3FinHeaders(http.MethodGet, path, "0"))
	AssertNil(err)
	AssertNil(stream.Close())
	return stream
}

const http3AccessLogUploadPath = "/interface_stats.json"

func http3AccessLogPartialUpload(vpp *VppInstance, conn *quic.Conn) *quic.Stream {
	GinkgoHelper()
	partial := append(http3FinHeaders(http.MethodPost, http3AccessLogUploadPath, "8"), http3FinFrame(0, []byte("part"))...)
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = stream.Write(partial)
	AssertNil(err)
	http3WaitForIncompleteBody(vpp, stream.StreamID(), len(partial))
	return stream
}

func Http3AccessLogMultiplexingTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	const filePath, missingPath = "/reply.txt", "/missing.txt"
	body := strings.Repeat("x", 2<<20)
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+filePath, body))
	AssertEmpty(vpp.Vppctl("http static server uri https://%s http3 www-root %s access-log", address, wwwRootPath))

	conn, peer := http3AccessLogConnect(s, address)

	slow := http3AccessLogGet(conn, filePath+"?key=value")
	http3ReadEarlyResponseHeaders(slow, "200")
	// The client withholds stream credit for the large reply after reading its headers.
	Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, defaultHttpTimeout,
		100*time.Millisecond).Should(ContainSubstring("req state: app io more data"))

	streaming := http3StreamingTxRequest(conn, http.MethodGet, missingPath, "streaming", true)
	AssertEmpty(http3ReadEarlyResponse(streaming, "404"))
	first := awaitHttpAccessLogRecords(logPath, 1)[0]
	Log(first)
	connectionID := checkHttpAccessLogRecord(first, peer, 4, "HTTP/3", http.MethodGet, missingPath, http.StatusNotFound, "completed")
	checkHttpAccessLogBodyBytes(first, len("streaming"), 0)

	AssertNil(slow.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	AssertEqual(body, string(http3StreamingTxBody(slow)))
	second := awaitHttpAccessLogRecords(logPath, 2)[1]
	Log(second)
	AssertEqual(connectionID, checkHttpAccessLogRecord(second, peer, 0, "HTTP/3", http.MethodGet, filePath, http.StatusOK, "completed"))
	checkHttpAccessLogBodyBytes(second, 0, len(body))

	canceled := http3AccessLogGet(conn, filePath)
	http3ReadEarlyResponseHeaders(canceled, "200")
	// QUIC must process the request FIN before the client cancels the pending response.
	Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, defaultHttpTimeout,
		100*time.Millisecond).Should(WithTransform(http3QuicStreamSession(canceled.StreamID()),
		ContainSubstring("session: state: transport-closing")))
	canceled.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	third := awaitHttpAccessLogRecords(logPath, 3)[2]
	Log(third)
	AssertEqual(connectionID, checkHttpAccessLogRecord(third, peer, 8, "HTTP/3", http.MethodGet, filePath, http.StatusOK, "aborted"))

	AssertEmpty(http3ReadEarlyResponse(http3AccessLogGet(conn, missingPath), "404"))
	fourth := awaitHttpAccessLogRecords(logPath, 4)[3]
	Log(fourth)
	AssertEqual(connectionID, checkHttpAccessLogRecord(fourth, peer, 12, "HTTP/3", http.MethodGet, missingPath, http.StatusNotFound, "completed"))
	checkHttpAccessLogBodyBytes(fourth, 0, 0)
}

func Http3AccessLogEarlyResponseTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri https://%s http3 url-handlers access-log", address))
	conn, peer := http3AccessLogConnect(s, address)
	const target = "/version.json"
	send := func(request []byte) *quic.Stream {
		GinkgoHelper()
		stream, err := conn.OpenStream()
		AssertNil(err)
		AssertNil(stream.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		_, err = stream.Write(request)
		AssertNil(err)
		return stream
	}

	malformed := send(http3FinHeaders(http.MethodGet, target, "invalid"))
	_, err := malformed.Read([]byte{0})
	AssertMatchError(err, &quic.StreamError{StreamID: malformed.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
	oversized := send(quicvarint.Append(quicvarint.Append(nil, 0x01), 1<<30))
	AssertEmpty(http3ReadEarlyResponse(oversized, "431"))

	fields := []qpack.HeaderField{{Name: ":method", Value: http.MethodGet}, {Name: ":scheme", Value: "web+demo"},
		{Name: ":authority", Value: address}, {Name: ":path", Value: target + "?key=value"}}
	misdirected := send(http3EarlyHeaders(fields))
	AssertEmpty(http3ReadEarlyResponse(misdirected, "421"))
	Eventually(misdirected.Context().Done(), defaultHttpTimeout).Should(BeClosed())
	AssertMatchError(context.Cause(misdirected.Context()), &quic.StreamError{StreamID: misdirected.StreamID(),
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError), Remote: true})

	fields[0].Value = "X-EXTENSION"
	fields[1].Value = "https"
	unsupported := send(http3EarlyHeaders(fields))
	http3CloseRequest(unsupported, http3.ErrCodeNoError)
	AssertEmpty(http3ReadEarlyResponse(unsupported, "501"))

	const tunnelTarget = "[2001:db8::1]:443"
	fields[0].Value = "CONNECT-UDP"
	fields[1].Value = "web+demo"
	fields[2].Value = "log%40user:sample-password@" + tunnelTarget
	fields[3].Value = "/"
	legacy := send(http3EarlyHeaders(fields))
	http3CloseRequest(legacy, http3.ErrCodeNoError)
	AssertEmpty(http3ReadEarlyResponse(legacy, "421"))

	extended := send(http3EarlyHeaders([]qpack.HeaderField{
		{Name: ":method", Value: http.MethodConnect}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: address}, {Name: ":path", Value: target + "?key=value"},
		{Name: ":protocol", Value: "unknown-protocol"},
	}))
	http3CloseRequest(extended, http3.ErrCodeNoError)
	AssertEmpty(http3ReadEarlyResponse(extended, "501"))

	ordinary := send(http3FinHeaders(http.MethodGet, target, "0"))
	AssertNil(ordinary.Close())
	AssertNotEmpty(http3ReadEarlyResponse(ordinary, "200"))

	records := awaitHttpAccessLogRecords(logPath, 5)
	for _, record := range records {
		Log(record)
	}
	connectionID := checkHttpAccessLogRecord(records[0], peer, 8, "HTTP/3", http.MethodGet, target, http.StatusMisdirectedRequest, "completed")
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[1], peer, 12, "HTTP/3", "UNKNOWN", target, http.StatusNotImplemented, "completed"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[2], peer, 16, "HTTP/3", "CONNECT-UDP", tunnelTarget, http.StatusMisdirectedRequest, "completed"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[3], peer, 20, "HTTP/3", http.MethodConnect, target, http.StatusNotImplemented, "completed"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[4], peer, 24, "HTTP/3", http.MethodGet, target, http.StatusOK, "completed"))
}

func Http3AccessLogStreamAbortTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri https://%s http3 url-handlers access-log", address))
	conn, peer := http3AccessLogConnect(s, address)
	var connectionID uint64
	for i, reset := range []bool{true, false} {
		stream := http3AccessLogPartialUpload(vpp, conn)
		if reset {
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		} else {
			AssertNil(stream.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
			AssertNil(stream.Close())
			_, err := stream.Read([]byte{0})
			AssertMatchError(err, &quic.StreamError{StreamID: stream.StreamID(),
				ErrorCode: quic.StreamErrorCode(http3.ErrCodeMessageError), Remote: true})
		}
		record := awaitHttpAccessLogRecords(logPath, i+1)[i]
		Log(record)
		id := checkHttpAccessLogRecord(record, peer, uint64(stream.StreamID()), "HTTP/3", http.MethodPost, http3AccessLogUploadPath, 0, "aborted")
		checkHttpAccessLogBodyBytes(record, len("part"), 0)
		if i == 0 {
			connectionID = id
		} else {
			AssertEqual(connectionID, id)
		}
	}
	AssertNotEmpty(http3ReadEarlyResponse(http3AccessLogGet(conn, "/version.json"), "200"))
	record := awaitHttpAccessLogRecords(logPath, 3)[2]
	Log(record)
	AssertEqual(connectionID, checkHttpAccessLogRecord(record, peer, 8, "HTTP/3", http.MethodGet, "/version.json", http.StatusOK, "completed"))
}

func Http3AccessLogConnectionAbortTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	idleAddress := net.JoinHostPort(s.VppAddr(), s.Ports.Port2)
	const filePath, versionPath = "/reply.txt", "/version.json"
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+filePath, strings.Repeat("x", 2<<20)))
	AssertEmpty(vpp.Vppctl("http static server uri https://%s http3 www-root %s url-handlers access-log", address, wwwRootPath))
	AssertEmpty(vpp.Vppctl("http static listener add uri https://%s http3 www-root %s url-handlers keepalive-timeout 3 access-log", idleAddress, wwwRootPath))
	checkCleanup := http3ServerSessionCleanupCheck(vpp)
	sessions := func() string { return vpp.Vppctl("show session verbose 2") }
	parentID := regexp.MustCompile(`^\[(\d+):(\d+)\]\[H3\]`)
	seen := make(map[uint64]bool)

	causes := []string{"peer close", "protocol error", "idle timeout"}
	if vpp.CpuConfig.NumWorkers == 0 {
		// clear session sends the app notification from the CLI's main thread.
		causes = append(causes, "parent app close")
	}
	for i, cause := range causes {
		By(cause)
		serverAddress := address
		if cause == "idle timeout" {
			serverAddress = idleAddress
		}
		conn, peer := http3AccessLogConnect(s, serverAddress)
		AssertNotEmpty(http3ReadEarlyResponse(http3AccessLogGet(conn, versionPath), "200"))
		// Leave one response blocked by QUIC flow control and another request awaiting upload data.
		http3ReadEarlyResponseHeaders(http3AccessLogGet(conn, filePath), "200")
		http3AccessLogPartialUpload(vpp, conn)

		switch cause {
		case "peer close":
			AssertNil(conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""))
		case "protocol error":
			stream, err := conn.OpenStream()
			AssertNil(err)
			AssertNil(stream.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
			// GOAWAY on a request stream is a connection error.
			_, err = stream.Write(http3FinFrame(0x07, []byte{0}))
			AssertNil(err)
			Eventually(conn.Context().Done(), defaultHttpTimeout).Should(BeClosed())
			AssertMatchError(context.Cause(conn.Context()), &quic.ApplicationError{
				ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeFrameUnexpected), Remote: true})
		case "parent app close":
			parent := http3ServerParentSession(serverAddress + "->" + peer.String())
			match := parentID.FindStringSubmatch(parent(sessions()))
			Expect(match).To(HaveLen(3), "expected an HTTP/3 parent session for %s", peer)
			AssertEmpty(vpp.Vppctl("clear session thread %s session %s", match[1], match[2]))
			Eventually(conn.Context().Done(), defaultHttpTimeout).Should(BeClosed())
			AssertMatchError(context.Cause(conn.Context()), &quic.ApplicationError{
				ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeNoError), Remote: true})
		case "idle timeout":
			Eventually(conn.Context().Done(), defaultHttpTimeout).Should(BeClosed())
			Expect(context.Cause(conn.Context())).To(BeAssignableToTypeOf(&quic.IdleTimeoutError{}))
		}

		records := awaitHttpAccessLogRecords(logPath, 3*(i+1))[3*i:]
		for _, record := range records {
			Log(record)
		}
		id := checkHttpAccessLogRecord(records[0], peer, 0, "HTTP/3", http.MethodGet, versionPath, http.StatusOK, "completed")
		AssertEqual(false, seen[id], "connection IDs must be distinct")
		seen[id] = true
		aborted := slices.Clone(records[1:])
		slices.Sort(aborted)
		AssertEqual(id, checkHttpAccessLogRecord(aborted[0], peer, 4, "HTTP/3", http.MethodGet, filePath, http.StatusOK, "aborted"))
		AssertEqual(id, checkHttpAccessLogRecord(aborted[1], peer, 8, "HTTP/3", http.MethodPost, http3AccessLogUploadPath, 0, "aborted"))
		checkCleanup()
	}
}

func Http3AccessLogListenerFilterTest(s *Http3Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	allowedAddr := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	filteredAddr := net.JoinHostPort(s.VppAddr(), s.Ports.Port2)
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	startHttpAccessLogFilteredListeners(vpp, "https://"+allowedAddr, "https://"+filteredAddr, "http3 url-handlers")
	checkCleanup := http3ServerSessionCleanupCheck(vpp)

	exercise := func(address string) netip.AddrPort {
		GinkgoHelper()
		conn, peer := http3AccessLogConnect(s, address)
		AssertNotEmpty(http3ReadEarlyResponse(http3AccessLogGet(conn, "/version.json"), "200"))
		http3AccessLogPartialUpload(vpp, conn)
		AssertNil(conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""))
		checkCleanup()
		return peer
	}
	exercise(filteredAddr)
	// A second allowed connection checks that cleanup left the collector stream readable.
	for i := range 2 {
		allowed := exercise(allowedAddr)
		records := awaitHttpAccessLogRecords(logPath, 2*(i+1))[2*i:]
		Log(records[0])
		Log(records[1])
		id := checkHttpAccessLogRecord(records[0], allowed, 0, "HTTP/3", http.MethodGet, "/version.json", http.StatusOK, "completed")
		AssertEqual(id, checkHttpAccessLogRecord(records[1], allowed, 4, "HTTP/3", http.MethodPost, http3AccessLogUploadPath, 0, "aborted"))
	}
	output, err := os.ReadFile(logPath)
	AssertNil(err)
	Expect(string(output)).To(And(Not(ContainSubstring("[tcp]")), Not(ContainSubstring("session stats envelope"))))
}

func Http2AccessLogEarlyResponseTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers access-log", address))

	p := http2RxConnect(address)
	defer p.conn.Close()
	peer := p.conn.LocalAddr().(*net.TCPAddr).AddrPort()
	const target = "/version.json"
	fields := http2RxRequest(address, http.MethodGet, "invalid")
	fields[1].Value = "web+demo"
	fields[3].Value = target + "?key=value"
	AssertNil(p.headers(1, fields, true, false))
	AssertNil(p.expectReset(1, http2.ErrCodeProtocol))

	// The early 421 takes precedence over the missing body despite END_STREAM.
	fields[4].Value = "4"
	AssertNil(p.headers(3, fields, true, false))
	headers, err := p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(3), headers.StreamID)
	AssertEqual("421", headers.PseudoValue("status"))
	AssertEqual(true, headers.StreamEnded())

	fields = fields[:4]
	fields[0].Value = "X-EXTENSION"
	fields[1].Value = "http"
	AssertNil(p.headers(5, fields, true, false))
	headers, err = p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(5), headers.StreamID)
	AssertEqual("501", headers.PseudoValue("status"))
	AssertEqual(true, headers.StreamEnded())

	const tunnelTarget = "example.test:443"
	legacy := http2RxRequest("log%40user:sample-password@"+tunnelTarget, "CONNECT-UDP")
	legacy[1].Value = "web+demo"
	legacy[3].Value = "/"
	AssertNil(p.headers(7, legacy, true, false))
	headers, err = p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(7), headers.StreamID)
	AssertEqual("421", headers.PseudoValue("status"))
	AssertEqual(true, headers.StreamEnded())

	fields[0].Value = http.MethodConnect
	extended := append(slices.Clone(fields), hpack.HeaderField{Name: ":protocol", Value: "unknown-protocol"})
	AssertNil(p.headers(9, extended, true, false))
	headers, err = p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(9), headers.StreamID)
	AssertEqual("501", headers.PseudoValue("status"))
	AssertEqual(true, headers.StreamEnded())

	// A normal reply on the same connection proves the collector has read past the early replies.
	fields[0].Value = http.MethodGet
	AssertNil(p.headers(11, fields, true, false))
	_, status, err := p.response(11)
	AssertNil(err)
	AssertEqual("200", status)
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(4, HttpStatTotal(stats, "requests received"), stats)

	records := awaitHttpAccessLogRecords(logPath, 5)
	connectionID := checkHttpAccessLogRecord(records[0], peer, 3, "HTTP/2", http.MethodGet, target,
		http.StatusMisdirectedRequest, "completed")
	checkHttpAccessLogBodyBytes(records[0], 0, 0)
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[1], peer, 5, "HTTP/2", "UNKNOWN", target,
		http.StatusNotImplemented, "completed"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[2], peer, 7, "HTTP/2", "CONNECT-UDP", tunnelTarget,
		http.StatusMisdirectedRequest, "completed"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[3], peer, 9, "HTTP/2", http.MethodConnect, target,
		http.StatusNotImplemented, "completed"))
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[4], peer, 11, "HTTP/2", http.MethodGet, target,
		http.StatusOK, "completed"))
}

func Http2AccessLogPeerFinTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	if vpp.CpuConfig.NumWorkers > 0 {
		Skip("the held reply URL handler runs on the main thread")
	}
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers access-log", address))
	AssertEmpty(vpp.Vppctl("test-url-handler enable"))

	p := http2RxConnect(address)
	defer p.conn.Close()
	tcp := p.conn.(*net.TCPConn)
	peer := tcp.LocalAddr().(*net.TCPAddr)
	const target = "/test_held"
	fields := http2RxRequest(address, http.MethodGet)
	fields[3].Value = target
	AssertNil(p.headers(1, fields, true, false))
	heldReply := fmt.Sprintf("held reply for peer %s port %d", peer.IP, peer.Port)
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(strings.TrimSpace, Equal(heldReply)),
		"test-url-handler held-reply")
	AssertNil(tcp.CloseWrite())

	// Release the held reply only after VPP receives FIN on this connection.
	awaitHTTP1CLI(vpp, defaultHttpTimeout, ContainSubstring("CLOSE_WAIT"), "show session tcp %s->%s", address, peer)
	stats := vpp.Vppctl("show http stats version 2")
	AssertEqual(1, HttpStatTotal(stats, "requests received"), stats)
	AssertEqual(0, HttpStatTotal(stats, "responses sent"), stats)
	AssertEmpty(vpp.Vppctl("test-url-handler held-reply release"))

	AssertNil(tcp.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	headers, err := p.readExpectHeaders()
	AssertNil(err)
	AssertEqual(uint32(1), headers.StreamID)
	AssertEqual("200", headers.PseudoValue("status"))
	body, _, err := http2TxReadBody(p, 1, 65535, false)
	AssertNil(err)
	AssertEqual("held data", string(body))

	record := awaitHttpAccessLogRecords(logPath, 1)[0]
	checkHttpAccessLogRecord(record, peer.AddrPort(), 1, "HTTP/2", http.MethodGet, target, http.StatusOK, "completed")
}

func Http2AccessLogTimeoutTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers keepalive-timeout 2 access-log", address))

	p := http2RxConnect(address)
	defer p.conn.Close()
	// Both streams use a POST handler that waits for the request body.
	const target = "/interface_stats.json"
	fields := http2RxRequest(address, http.MethodPost, "4")
	fields[3].Value = target
	AssertNil(p.headers(1, fields, false, false))
	AssertNil(p.data(1, []byte("ab"), false, 0))
	AssertNil(p.headers(3, fields, false, false))
	AssertNil(p.data(3, []byte("c"), false, 0))
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(func(stats string) int {
		return HttpStatTotal(stats, "request body bytes received")
	}, Equal(3)), "show http stats version 2")

	// Leave the write side open after the server's FIN so the records must arrive before TCP cleanup.
	AssertNil(p.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	for {
		frame, err := p.framer.ReadFrame()
		if err == io.EOF {
			break
		}
		AssertNil(err)
		handled, err := p.control(frame)
		AssertNil(err)
		Expect(handled).To(BeTrue(), "unexpected frame before timeout: %v", frame)
	}
	AssertEqual(1, HttpStatTotal(vpp.Vppctl("show http stats version 2"), "connections idle timeout"))

	records := awaitHttpAccessLogRecords(logPath, 2)
	slices.Sort(records)
	peer := p.conn.LocalAddr().(*net.TCPAddr).AddrPort()
	Log(records[0])
	Log(records[1])
	connectionID := checkHttpAccessLogRecord(records[0], peer, 1, "HTTP/2", http.MethodPost, target, 0, "aborted")
	AssertEqual(connectionID, checkHttpAccessLogRecord(records[1], peer, 3, "HTTP/2", http.MethodPost, target, 0, "aborted"))
	checkHttpAccessLogBodyBytes(records[0], 2, 0)
	checkHttpAccessLogBodyBytes(records[1], 1, 0)
}

const addHttpAccessLogListenerFilter = "app evt-collector add app http_static_server listener %s"

func startHttpAccessLogFilteredListeners(vpp *VppInstance, allowedURI, filteredURI, options string) string {
	GinkgoHelper()

	const showListeners = "show app http_static_server listeners"
	listenerPattern := regexp.MustCompile(`(?m)^\[0:([0-9]+)\]\[H\]`)
	AssertEmpty(vpp.Vppctl("http static server uri %s www-root %s access-log %s", allowedURI, wwwRootPath, options))
	output := vpp.Vppctl(showListeners)
	listeners := listenerPattern.FindAllStringSubmatch(output, -1)
	Expect(listeners).To(HaveLen(1), "%s", output)
	allowedListener := listeners[0][1]
	AssertEmpty(vpp.Vppctl(addHttpAccessLogListenerFilter, allowedListener))
	AssertEmpty(vpp.Vppctl("http static listener add uri %s www-root %s access-log %s", filteredURI, wwwRootPath, options))
	output = vpp.Vppctl(showListeners)
	listeners = listenerPattern.FindAllStringSubmatch(output, -1)
	Expect(listeners).To(HaveLen(2), "%s", output)
	filteredListener := listeners[0][1]
	if filteredListener == allowedListener {
		return listeners[1][1]
	}
	return filteredListener
}

func HttpAccessLogListenerFilterTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	allowedAddr := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	filteredAddr := net.JoinHostPort(s.VppAddr(), s.GeneratePort())
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	const target, body = "/reply.txt", "response"
	AssertNil(vpp.Container.CreateFile(wwwRootPath+target, body))
	filteredListener := startHttpAccessLogFilteredListeners(vpp, "tcp://"+allowedAddr, "tcp://"+filteredAddr, "")

	allowedConn, err := net.DialTimeout("tcp", allowedAddr, defaultHttpTimeout)
	AssertNil(err)
	defer allowedConn.Close()
	httpAccessLogGet(allowedConn, bufio.NewReader(allowedConn), allowedAddr, target, body)
	first := awaitHttpAccessLogRecords(logPath, 1)[0]
	checkHttpAccessLogRecord(first, allowedConn.LocalAddr().(*net.TCPAddr).AddrPort(), 1, "HTTP/1", http.MethodGet, target,
		http.StatusOK, "completed")

	filteredConn, err := net.DialTimeout("tcp", filteredAddr, defaultHttpTimeout)
	AssertNil(err)
	defer filteredConn.Close()
	reader := bufio.NewReader(filteredConn)
	httpAccessLogGet(filteredConn, reader, filteredAddr, target, body)

	// A record for the next request on the same connection proves that the sink
	// has read past any record the previous request could have queued.
	AssertEmpty(vpp.Vppctl(addHttpAccessLogListenerFilter, filteredListener))
	httpAccessLogGet(filteredConn, reader, filteredAddr, target, body)
	second := awaitHttpAccessLogRecords(logPath, 2)[1]
	checkHttpAccessLogRecord(second, filteredConn.LocalAddr().(*net.TCPAddr).AddrPort(), 2, "HTTP/1", http.MethodGet, target,
		http.StatusOK, "completed")
}

func Http2AccessLogTlsListenerFilterTest(s *Http2Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	allowedAddr := net.JoinHostPort(s.VppAddr(), s.Ports.Port1)
	filteredAddr := net.JoinHostPort(s.VppAddr(), s.Ports.Port2)
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	const target, body = "/reply.txt", "response"
	AssertNil(vpp.Container.CreateFile(wwwRootPath+target, body))
	filteredListener := startHttpAccessLogFilteredListeners(vpp, "tls://"+allowedAddr, "tls://"+filteredAddr, "")

	connect := func(address string) *http2RxPeer {
		GinkgoHelper()
		dialer := net.Dialer{Timeout: defaultHttpTimeout}
		conn, err := tls.DialWithDialer(&dialer, "tcp", address, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		})
		AssertNil(err)
		DeferCleanup(func() { conn.Close() })
		AssertEqual("h2", conn.ConnectionState().NegotiatedProtocol)
		return http2RxHandshake(conn)
	}
	get := func(p *http2RxPeer, address string, id uint32) {
		GinkgoHelper()
		AssertNil(p.conn.SetDeadline(time.Now().Add(defaultHttpTimeout)))
		fields := http2RxRequest(address, http.MethodGet)
		fields[1].Value = "https"
		fields[3].Value = target
		AssertNil(p.headers(id, fields, true, false))
		reply, status, err := p.response(id)
		AssertNil(err)
		AssertEqual("200", status)
		AssertEqual(body, string(reply))
	}

	allowed := connect(allowedAddr)
	get(allowed, allowedAddr, 1)
	first := awaitHttpAccessLogRecords(logPath, 1)[0]
	Log(first)
	connectionID := checkHttpAccessLogRecord(first, allowed.conn.LocalAddr().(*net.TCPAddr).AddrPort(), 1, "HTTP/2",
		http.MethodGet, target, http.StatusOK, "completed")

	filtered := connect(filteredAddr)
	get(filtered, filteredAddr, 1)
	// Stream 3 on the same connection proves the sink has read past any record for stream 1.
	AssertEmpty(vpp.Vppctl(addHttpAccessLogListenerFilter, filteredListener))
	get(filtered, filteredAddr, 3)
	second := awaitHttpAccessLogRecords(logPath, 2)[1]
	Log(second)
	AssertNotEqual(connectionID, checkHttpAccessLogRecord(second, filtered.conn.LocalAddr().(*net.TCPAddr).AddrPort(), 3, "HTTP/2",
		http.MethodGet, target, http.StatusOK, "completed"))
}

func HttpAccessLogAbortTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	AssertNil(vpp.Container.CreateFile(wwwRootPath+"/index.html", "response"))
	AssertEmpty(vpp.Vppctl("http static server"))
	AssertEmpty(vpp.Vppctl("http static listener add uri tcp://%s www-root %s access-log", address, wwwRootPath))

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = fmt.Fprintf(conn, "GET /index.html HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab", address)
	AssertNil(err)
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(func(stats string) int {
		return HttpStatTotal(stats, "request body bytes received")
	}, Equal(2)), "show http stats version 1")

	AssertNil(conn.(*net.TCPConn).CloseWrite())
	aborted := awaitHttpAccessLogRecords(logPath, 1)[0]
	Log(aborted)
	connectionID := checkHttpAccessLogRecord(aborted, conn.LocalAddr().(*net.TCPAddr).AddrPort(), 1, "HTTP/1", http.MethodGet,
		"/index.html", http.StatusBadRequest, "aborted")
	checkHttpAccessLogBodyBytes(aborted, 2, 0)
	AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	_, err = io.Copy(io.Discard, conn)
	AssertNil(err)

	replacement, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer replacement.Close()
	httpAccessLogGet(replacement, bufio.NewReader(replacement), address, "/index.html", "response")
	completed := awaitHttpAccessLogRecords(logPath, 2)[1]
	Log(completed)
	AssertNotEqual(connectionID, checkHttpAccessLogRecord(completed, replacement.LocalAddr().(*net.TCPAddr).AddrPort(), 1, "HTTP/1", http.MethodGet,
		"/index.html", http.StatusOK, "completed"))
}

func HttpAccessLogTimeoutTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s url-handlers keepalive-timeout 2 access-log", address))

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	AssertNil(conn.SetWriteDeadline(time.Now().Add(defaultHttpTimeout)))
	const target = "/interface_stats.json"
	_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\nab", target, address)
	AssertNil(err)
	awaitHTTP1CLI(vpp, defaultHttpTimeout, WithTransform(func(stats string) int {
		return HttpStatTotal(stats, "request body bytes received")
	}, Equal(2)), "show http stats version 1")

	// Keep the client write side open after the server's FIN so TCP cleanup
	// cannot account for the abort record within the log wait budget.
	AssertNil(conn.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	var buf [1]byte
	n, err := conn.Read(buf[:])
	AssertEqual(0, n)
	AssertMatchError(err, io.EOF)
	AssertEqual(1, HttpStatTotal(vpp.Vppctl("show http stats version 1"), "connections idle timeout"))

	record := awaitHttpAccessLogRecords(logPath, 1)[0]
	Log(record)
	checkHttpAccessLogRecord(record, conn.LocalAddr().(*net.TCPAddr).AddrPort(), 1, "HTTP/1", http.MethodPost, target, 0, "aborted")
	checkHttpAccessLogBodyBytes(record, 2, 0)
}

func HttpAccessLogBackpressureTest(s *Http1Suite) {
	vpp := s.Containers.Vpp.VppInstance
	logPath := startHttpAccessLogSink(s.Containers.Vpp, s.GeneratePort())
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	_, err := vpp.Container.Exec(false, "mkdir -p %s", wwwRootPath)
	AssertNil(err)
	const target, body = "/reply.txt", "response"
	AssertNil(vpp.Container.CreateFile(wwwRootPath+target, body))
	AssertEmpty(vpp.Vppctl("http static server uri tcp://%s www-root %s access-log", address, wwwRootPath))

	conn, err := net.DialTimeout("tcp", address, defaultHttpTimeout)
	AssertNil(err)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	peer := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	httpAccessLogGet(conn, reader, address, target, body)
	first := awaitHttpAccessLogRecords(logPath, 1)[0]
	connectionID := checkHttpAccessLogRecord(first, peer, 1, "HTTP/1", http.MethodGet, target, http.StatusOK, "completed")

	pidFile := filepath.Join(vpp.Container.GetContainerWorkDir(), httpAccessLogSinkPIDFile)
	output, err := vpp.Container.Exec(false, `sh -c 'kill -STOP "$(cat "%s")"'`, pidFile)
	AssertNil(err, output)
	paused := true
	defer func() {
		if paused {
			_, _ = vpp.Container.Exec(false, `sh -c 'kill -CONT "$(cat "%s")"'`, pidFile)
		}
	}()

	// Fill the collector FIFO and backlog on the worker serving this connection.
	const requestsWhilePaused = 320
	for range requestsWhilePaused {
		httpAccessLogGet(conn, reader, address, target, body)
	}
	const counter = "access log records dropped"
	dropped := HttpStatTotal(vpp.Vppctl("show http stats version 1"), counter)
	Expect(dropped).To(BeNumerically(">", 0))
	Expect(dropped).To(BeNumerically("<", requestsWhilePaused))

	output, err = vpp.Container.Exec(false, `sh -c 'kill -CONT "$(cat "%s")"'`, pidFile)
	AssertNil(err, output)
	paused = false
	// Draining the sink must flush every queued record without another request.
	delivered := 1 + requestsWhilePaused - dropped
	awaitHttpAccessLogRecords(logPath, delivered)

	httpAccessLogGet(conn, reader, address, target, body)
	last := awaitHttpAccessLogRecords(logPath, delivered+1)[delivered]
	AssertEqual(connectionID, checkHttpAccessLogRecord(last, peer, uint64(requestsWhilePaused+2), "HTTP/1", http.MethodGet,
		target, http.StatusOK, "completed"))
	AssertEqual(dropped, HttpStatTotal(vpp.Vppctl("show http stats version 1"), counter))
}
