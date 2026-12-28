package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/gomega"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

func init() {
	RegisterQuicSuite("QuicSuiteZeroCopy", QuicBuiltinVperfZeroCopyTest,
		QuicBuiltinVperfBidirectionalZeroCopyTest)
	RegisterQuicSuite("QuicSuiteVperf", QuicBuiltinVperfTest, QuicBuiltinVperfBidirectionalTest,
		QuicReorderTest)
	RegisterQuicSuite("QuicSuiteMisc", QuicAlpnMatchTest, QuicClientHelloRetryTest,
		QuicAlpnOverlapMatchTest, QuicAlpnServerPriorityMatchTest, QuicAlpnMismatchTest,
		QuicAlpnEmptyServerListTest, QuicAlpnEmptyClientListTest, QuicCrlRejectThenAllowTest,
		QuicPeerCertCloseTest, QuicServerNameTest)
	RegisterQuicMWTests(QuicCpsMWTest, QuicEngineObjectCountMigrationMWTest)
	RegisterNoTopoSuite("NoTopoSuiteQuic", QuicFailedHandshakeTest, QuicCryptoContextTest, QuicRxDatagramSizeTest,
		QuicEngineObjectCountTest, QuicConnectFailureTest, QuicStreamCloseTest, QuicStreamResetCloseTest,
		QuicStatelessResetCleanupTest)
	RegisterNoTopoMWTests(QuicEngineObjectCountMWTest, QuicAcceptTimeoutMWTest, QuicConnectFailureMWTest,
		QuicHandshakeTimeoutMWTest, QuicIdleTimeoutMWTest, QuicMigratedHandshakeDetachMWTest)
}

func QuicEngineObjectCountMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	QuicEngineObjectCountTest(s)
}

func quicStatTotal(output, label string) uint64 {
	counts := StatTableValues(output, label)
	AssertEqual(1, len(counts), label)
	return counts[0]
}

func quicEngineObjectCounts(vpp *VppInstance) []uint64 {
	stats := vpp.Vppctl("show quic stats")
	return []uint64{quicStatTotal(stats, "Connections"), quicStatTotal(stats, "Streams")}
}

func quicParseEngineObjectCounts(o string) []uint64 {
	pattern := regexp.MustCompile(`(?m)^(?:quicly connections|quicly streams):\s+(\d+)\r?$`)
	matches := pattern.FindAllStringSubmatch(o, -1)
	AssertEqual(2, len(matches), "missing engine object counts: "+o)
	result := make([]uint64, len(matches))
	for i, match := range matches {
		var err error
		result[i], err = strconv.ParseUint(match[1], 10, 64)
		AssertNil(err)
	}
	return result
}

func quicActiveTimerCounts(vpp *VppInstance) []uint64 {
	return quicParseActiveTimerCounts(vpp.Vppctl("show quic verbose"))
}

func quicParseActiveTimerCounts(o string) []uint64 {
	pattern := regexp.MustCompile(`(?m)^  active timers: ACCEPT (\d+) TX (\d+)\r?$`)
	matches := pattern.FindAllStringSubmatch(o, -1)
	AssertNotEmpty(matches, "missing active timer counts: "+o)
	AssertEqual(strings.Count(o, "connections without engine:"), len(matches),
		"expected timer counts for every thread: "+o)
	result := []uint64{0, 0}
	for _, match := range matches {
		for i := range result {
			count, err := strconv.ParseUint(match[i+1], 10, 64)
			AssertNil(err)
			result[i] += count
		}
	}
	return result
}

type quicCleanupCounts struct {
	ContextsPerThread []uint64
	EngineConnections uint64
	EngineStreams     uint64
	AcceptTimers      uint64
	TxTimers          uint64
}

func quicReadCleanupCounts(o string) quicCleanupCounts {
	objects := quicParseEngineObjectCounts(o)
	timers := quicParseActiveTimerCounts(o)
	pattern := regexp.MustCompile(`(?m)^Thread (\d+): ctx pool (\d+)/\d+\r?$`)
	pools := pattern.FindAllStringSubmatch(o, -1)
	AssertNotEmpty(pools, "missing context pool counts: "+o)
	AssertEqual(len(pools), strings.Count(o, "active timers:"), "missing per-thread counts: "+o)
	counts := quicCleanupCounts{
		ContextsPerThread: make([]uint64, len(pools)),
		EngineConnections: objects[0],
		EngineStreams:     objects[1],
		AcceptTimers:      timers[0],
		TxTimers:          timers[1],
	}
	for i, pool := range pools {
		AssertEqual(strconv.Itoa(i), pool[1], "unexpected context pool thread: "+o)
		var err error
		counts.ContextsPerThread[i], err = strconv.ParseUint(pool[2], 10, 64)
		AssertNil(err)
	}
	return counts
}

func quicCleanupCheck(timeout time.Duration, vpps ...*VppInstance) func() {
	baselines := make([]quicCleanupCounts, len(vpps))
	for i, vpp := range vpps {
		baselines[i] = quicReadCleanupCounts(vpp.Vppctl("show quic verbose"))
	}
	return func() {
		for i, vpp := range vpps {
			var output string
			EventuallyWithOffset(1, func() quicCleanupCounts {
				output = vpp.Vppctl("show quic verbose")
				return quicReadCleanupCounts(output)
			}).WithTimeout(timeout).WithPolling(100*time.Millisecond).
				Should(Equal(baselines[i]), func() string {
					return vpp.Container.Name + " QUIC resources did not return to baseline:\n" + output
				})
		}
	}
}

func QuicEngineObjectCountMigrationMWTest(s *QuicSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverVpp := s.Containers.ServerVpp.VppInstance
	// Connects start on worker 0. Receive on worker 1 to force UDP/QUIC
	// migration, so engine objects are freed on a different thread.
	for queue := range 2 {
		AssertEmpty(clientVpp.Vppctl("set interface rx-placement " + s.Interfaces.Client.VppName() +
			" queue " + strconv.Itoa(queue) + " worker 1"))
	}
	uri := "quic://" + net.JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)
	for range 2 {
		o := clientVpp.Vppctl("test tls client uri " + uri)
		Log(o)
		AssertContains(o, "TLS version: 1.3")
		checkCleanup()
		for _, vpp := range []*VppInstance{clientVpp, serverVpp} {
			Log(vpp.Vppctl("show quic"))
		}
	}
}

func QuicEngineObjectCountTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	Log(vpp.Vppctl("test tls server alpn-proto1 3 uri quic://" + address))
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)
	listenerSessions := vpp.Vppctl("show session")
	counts := func() []uint64 {
		return quicEngineObjectCounts(vpp)
	}
	baseline := counts()
	AssertEqual([]uint64{0, 0}, baseline, "listeners must not create engine connection objects")
	o := vpp.Vppctl("show quic")
	AssertNotContains(o, "VPP Context Details")
	AssertNotContains(o, "Smoothed RTT")
	AssertNotContains(o, "active timers:")
	verbose := func() string { return vpp.Vppctl("show quic verbose") }
	o = verbose()
	AssertContains(o, "Thread 0: connections 0 streams 0 listeners 1 reserved 1")
	nThreads := len(quicReadCleanupCounts(o).ContextsPerThread)
	AssertNotContains(o, "conn state ")
	AssertContains(o, "Smoothed RTT")
	timerCounts := func() []uint64 { return quicActiveTimerCounts(vpp) }
	AssertEqual([]uint64{0, 0}, timerCounts(), "listeners must not create timers")
	sessionDetails := func() string { return vpp.Vppctl("show session verbose 2") }
	AssertNotContains(sessionDetails(), " timers: ACCEPT ")
	waitCounts := func(expected []uint64) {
		Eventually(counts, 5*time.Second, 100*time.Millisecond).Should(Equal(expected))
	}
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := quic.DialAddr(ctx, address,
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
			&quic.Config{Versions: []quic.Version{quic.Version1}})
		cancel()
		AssertNil(err)
		defer conn.CloseWithError(0, "test complete")
		waitCounts([]uint64{1, 0})
		Eventually(timerCounts, 5*time.Second, 100*time.Millisecond).Should(Equal([]uint64{0, 1}))
		Eventually(sessionDetails, 5*time.Second, 100*time.Millisecond).
			Should(ContainSubstring(" timers: ACCEPT inactive TX active"))
		AssertNotContains(vpp.Vppctl("show session verbose"), " timers: ACCEPT ")
		Eventually(verbose, 5*time.Second, 100*time.Millisecond).Should(And(
			MatchRegexp(`Thread \d+: connections 1 streams 0 listeners \d+ reserved 1`),
			ContainSubstring("conn state READY: 1"),
		))
		connectionContexts := quicReadCleanupCounts(verbose()).ContextsPerThread

		stream, err := conn.OpenStream()
		AssertNil(err)
		_, err = stream.Write([]byte("count this stream"))
		AssertNil(err)
		waitCounts([]uint64{1, 1})
		AssertEqual(1, strings.Count(sessionDetails(), " timers: ACCEPT "),
			"only the connection should show timers, not its stream or listeners")
		Eventually(verbose, 5*time.Second, 100*time.Millisecond).
			Should(MatchRegexp(`Thread \d+: connections 1 streams 1 listeners \d+ reserved 1`))
		Eventually(func() uint64 {
			return quicStatTotal(vpp.Vppctl("show quic stats"), "QUIC packets acknowledged")
		}, 5*time.Second, 100*time.Millisecond).Should(BeNumerically(">", 0))
		AssertEmpty(vpp.Vppctl("clear quic stats"))
		o = vpp.Vppctl("show quic stats thread 0")
		AssertEqual([]uint64{0, 0}, StatTableValues(o, "Accepted streams"))
		AssertEqual(uint64(1), quicStatTotal(o, "Connections"))
		AssertEqual(uint64(1), quicStatTotal(o, "Streams"))

		stream.CancelRead(1)
		stream.CancelWrite(1)
		waitCounts([]uint64{1, 0})
		AssertNil(context.Cause(conn.Context()), "stream reset must leave connection alive")
		Eventually(func() []uint64 {
			return quicReadCleanupCounts(verbose()).ContextsPerThread
		}, 5*time.Second, 100*time.Millisecond).Should(Equal(connectionContexts),
			"stream reset must release its VPP context")

		// Closing a connection must also destroy any remaining streams.
		stream, err = conn.OpenStream()
		AssertNil(err)
		_, err = stream.Write([]byte("close with this stream still open"))
		AssertNil(err)
		waitCounts([]uint64{1, 1})
		AssertNil(conn.CloseWithError(0, "test complete"))
		checkCleanup()
		Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
			Should(Equal(listenerSessions))
		Eventually(verbose, 5*time.Second, 100*time.Millisecond).Should(And(
			Not(ContainSubstring("conn state ")),
			Not(MatchRegexp(`(?m)^Thread \d+: connections \d+ streams [1-9]`)),
		), "verbose context counts must return to the listener baseline")
		o = vpp.Vppctl("show quic stats")
		AssertEqual(uint64(1), quicStatTotal(o, "Accepted streams"))
		AssertEqual(uint64(0), quicStatTotal(o, "Opened streams"))
		// The first stream was already open at clear and both streams closed afterward.
		AssertEqual(uint64(2), quicStatTotal(o, "Closed streams"))
		AssertEqual(uint64(1), quicStatTotal(o, "Closed connections"))
		AssertEqual(uint64(1), quicStatTotal(o, "Peer connection closes"))
		AssertEqual(uint64(0), quicStatTotal(o, "RX stateless resets"))
		// The handshake completed before clear, so each connection datagram
		// after clear carried one 1-RTT packet.
		sent := quicStatTotal(o, "QUIC packets sent")
		Expect(sent).To(BeNumerically(">", 0))
		AssertEqual(quicStatTotal(o, "TX UDP datagrams enqueued"), sent+quicStatTotal(o, "TX stateless resets enqueued"),
			"teardown must preserve post-clear packet deltas")
	}

	header, _, _ := strings.Cut(o, "\n")
	AssertEqual([]string{"Counter", "Total"}, strings.Fields(header))
	labels := []string{"Accepted streams", "Closed streams", "Closed connections"}
	sums := make([]uint64, len(labels))
	for thread := range nThreads {
		id := strconv.Itoa(thread)
		stats := vpp.Vppctl("show quic stats thread " + id)
		header, _, _ := strings.Cut(stats, "\n")
		AssertEqual([]string{"Counter", "Total", "Thread", id}, strings.Fields(header))
		for i, label := range labels {
			counts := StatTableValues(stats, label)
			AssertEqual(2, len(counts), label)
			AssertEqual(quicStatTotal(o, label), counts[0], label)
			sums[i] += counts[1]
		}
	}
	for i, label := range labels {
		AssertEqual(quicStatTotal(o, label), sums[i], label)
	}
	AssertContains(vpp.Vppctl("show quic stats thread "+strconv.Itoa(nThreads)), "invalid QUIC thread")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, address,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"no-match"}},
		&quic.Config{Versions: []quic.Version{quic.Version1}})
	if conn != nil {
		defer conn.CloseWithError(0, "test complete")
	}
	AssertNotNil(err, "ALPN mismatch must fail the handshake")
	checkCleanup()
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(listenerSessions))
	Log(vpp.Vppctl("show quic"))
}

func QuicStreamCloseTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertContains(vpp.Vppctl("test tls server echo rx-fifo-size 1m alpn-proto1 3 uri quic://"+address), "server started")
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)
	listenerSessions := vpp.Vppctl("show session")
	counts := func() []uint64 { return quicEngineObjectCounts(vpp) }
	waitCounts := func(streams uint64) {
		Eventually(counts, 5*time.Second, 50*time.Millisecond).Should(Equal([]uint64{1, streams}))
	}
	for _, test := range []string{
		"bidi FIN", "bidi buffered FIN", "bidi buffered FIN parent close",
		"bidi RESET_STREAM", "bidi STOP_SENDING", "uni FIN", "uni RESET_STREAM",
	} {
		func() {
			Log("QUIC stream close case: %s", test)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := quic.DialAddr(ctx, address,
				&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
				&quic.Config{Versions: []quic.Version{quic.Version1},
					InitialStreamReceiveWindow: 1024, MaxStreamReceiveWindow: 1024})
			AssertNil(err)
			defer conn.CloseWithError(0, "test complete")
			frameStats := func() string { return vpp.Vppctl("show session verbose 2") }
			// Capture the parent baseline before opening any streams. The engine
			// stream count can reach zero before VPP releases its session record.
			Eventually(frameStats, defaultHttpTimeout, 100*time.Millisecond).
				Should(MatchRegexp(`(?m)^\[\d+:\d+\]\[Q\] conn [^\r\n]*\bESTABLISHED\b`))
			parentContexts := quicReadCleanupCounts(vpp.Vppctl("show quic verbose")).ContextsPerThread
			parentSessions := vpp.Vppctl("show session")
			waitParentCleanup := func() {
				waitCounts(0)
				Eventually(func() []uint64 {
					return quicReadCleanupCounts(vpp.Vppctl("show quic verbose")).ContextsPerThread
				}, defaultHttpTimeout, 100*time.Millisecond).Should(Equal(parentContexts),
					"stream context must be released while the parent remains open")
				Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
					Should(Equal(parentSessions))
				AssertNil(context.Cause(conn.Context()), "stream closure must preserve the parent connection")
			}
			roundTrip := func() {
				stream, err := conn.OpenStream()
				AssertNil(err)
				AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
				_, err = stream.Write([]byte("stream cleanup probe"))
				AssertNil(err)
				AssertNil(stream.Close())
				response, err := io.ReadAll(stream)
				AssertNil(err)
				AssertEqual("stream cleanup probe", string(response))
			}
			roundTrip()
			waitParentCleanup()
			switch test {
			case "bidi FIN":
				roundTrip()
			case "bidi buffered FIN", "bidi buffered FIN parent close":
				stream, err := conn.OpenStream()
				AssertNil(err)
				AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
				// Exceed the server's 8 KiB TX FIFO and withhold reads so
				// that FIN arrives while some input is still waiting to echo.
				payload := bytes.Repeat([]byte("buffered echo"), 1024)
				_, err = stream.Write(payload)
				AssertNil(err)
				AssertNil(stream.Close())
				Eventually(func() string { return vpp.Vppctl("show session verbose") },
					5*time.Second, 50*time.Millisecond).
					Should(MatchRegexp(`(?m)\[Q\] stream .*CLOSING\s+[1-9][0-9]*\s+[1-9][0-9]*\s*\r?$`))
				if test == "bidi buffered FIN parent close" {
					AssertNil(conn.CloseWithError(0, "close with buffered echo"))
					checkCleanup()
					Eventually(func() string { return vpp.Vppctl("show session") },
						5*time.Second, 100*time.Millisecond).Should(Equal(listenerSessions))
					return
				}
				response, err := io.ReadAll(stream)
				AssertNil(err)
				Expect(response).To(Equal(payload), "half-close must echo all buffered input")
			case "bidi RESET_STREAM":
				stream, err := conn.OpenStream()
				AssertNil(err)
				AssertNil(stream.SetDeadline(time.Now().Add(5 * time.Second)))
				_, err = stream.Write([]byte("reset this stream"))
				AssertNil(err)
				waitCounts(1)
				stream.CancelWrite(0x41)
				_, err = io.ReadAll(stream)
				if err != nil {
					Expect(err).To(BeAssignableToTypeOf(&quic.StreamError{}))
				}
				Eventually(frameStats, 5*time.Second, 100*time.Millisecond).
					Should(MatchRegexp(`rx frames: reset-stream [1-9][0-9]* stop-sending 0 `))
			case "bidi STOP_SENDING":
				stream, err := conn.OpenStream()
				AssertNil(err)
				AssertNil(stream.SetWriteDeadline(time.Now().Add(5 * time.Second)))
				written := make(chan error, 1)
				go func() {
					_, err := stream.Write(bytes.Repeat([]byte("x"), 128<<10))
					written <- err
				}()
				// The peer's 1 KiB receive window leaves VPP's echo TX FIFO
				// nonempty. Exercise STOP_SENDING with unsent application data.
				Eventually(func() string { return vpp.Vppctl("show session verbose") },
					5*time.Second, 100*time.Millisecond).
					Should(MatchRegexp(`(?m)\[Q\] stream .*ESTABLISHED\s+[0-9]+\s+[1-9][0-9]*\s*\r?$`))
				stream.CancelRead(0x42)
				Eventually(frameStats, 5*time.Second, 100*time.Millisecond).
					Should(MatchRegexp(`rx frames: reset-stream 0 stop-sending [1-9][0-9]* `))
				// Abort the flow-controlled writer only after STOP_SENDING
				// arrived, then check cleanup with both directions terminated.
				stream.CancelWrite(0x42)
				Eventually(written, 5*time.Second).Should(Receive(&err))
				if err != nil {
					Expect(err).To(BeAssignableToTypeOf(&quic.StreamError{}))
				}
			default:
				stream, err := conn.OpenUniStream()
				AssertNil(err)
				_, err = stream.Write([]byte("unidirectional cleanup"))
				AssertNil(err)
				waitCounts(1)
				if test == "uni FIN" {
					AssertNil(stream.Close())
				} else {
					stream.CancelWrite(0x43)
					Eventually(frameStats, 5*time.Second, 100*time.Millisecond).
						Should(MatchRegexp(`rx frames: reset-stream [1-9][0-9]* stop-sending 0 `))
				}
			}
			waitParentCleanup()
			roundTrip()
			waitParentCleanup()
			AssertNil(conn.CloseWithError(0, "test complete"))
			checkCleanup()
			Eventually(func() string { return vpp.Vppctl("show session") },
				5*time.Second, 100*time.Millisecond).Should(Equal(listenerSessions))
		}()
	}
}

func QuicStreamResetCloseTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertContains(vpp.Vppctl("test tls server alpn-proto1 3 uri quic://"+address), "server started")
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)
	sessions := vpp.Vppctl("show session")
	for _, waitForReset := range []bool{false, true} {
		for _, unidirectional := range []bool{false, true} {
			func() {
				Log("QUIC reset and close: unidirectional=%t wait for peer reset=%t", unidirectional, waitForReset)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, err := quic.DialAddr(ctx, address,
					&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
				AssertNil(err)
				defer conn.CloseWithError(0, "test complete")
				var stream interface {
					Write([]byte) (int, error)
					CancelWrite(quic.StreamErrorCode)
				}
				if unidirectional {
					stream, err = conn.OpenUniStream()
				} else {
					stream, err = conn.OpenStream()
				}
				AssertNil(err)
				_, err = stream.Write([]byte("reset and immediately close parent"))
				AssertNil(err)
				Eventually(func() []uint64 { return quicEngineObjectCounts(vpp) },
					5*time.Second, 50*time.Millisecond).Should(Equal([]uint64{1, 1}))
				stream.CancelWrite(0x44)
				if waitForReset {
					// An immediate connection close can preempt quic-go's pending
					// RESET_STREAM. Also verify cleanup after VPP receives the reset.
					Eventually(func() string { return vpp.Vppctl("show session verbose 2") }, defaultHttpTimeout, 100*time.Millisecond).
						Should(MatchRegexp(`rx frames: reset-stream [1-9][0-9]* `))
				}
				AssertNil(conn.CloseWithError(0, "close after canceling stream"))
				checkCleanup()
				Eventually(func() string { return vpp.Vppctl("show session") },
					5*time.Second, 100*time.Millisecond).Should(Equal(sessions))
			}()
		}
	}
}

func QuicPeerCertCloseTest(s *QuicSuite) {
	uri := "quic://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	a := s.CreateTlsCrlTestArtifacts("quic-peer-cert", s.Interfaces.Server.Ip4AddressString(),
		s.Containers.ServerVpp, s.Containers.ClientVpp)
	tlsPeerCertClose(s.Containers.ServerVpp.VppInstance, s.Containers.ClientVpp.VppInstance, uri, a)
}

func QuicServerNameTest(s *QuicSuite) {
	uri := "quic://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	a := s.CreateTlsTestArtifacts("quic-server-name", tlsTestServerName, nil, []string{tlsTestServerName},
		s.Containers.ServerVpp, s.Containers.ClientVpp)
	tlsServerName(s.Containers.ServerVpp.VppInstance, s.Containers.ClientVpp.VppInstance, uri, a)
}

func QuicCrlRejectThenAllowTest(s *QuicSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	a := s.CreateTlsCrlTestArtifacts("quic", s.Interfaces.Server.Ip4AddressString(),
		s.Containers.ServerVpp, s.Containers.ClientVpp)

	Log(serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri quic://" + serverAddress))
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	uri := "quic://" + serverAddress
	o := clientVpp.Vppctl("test tls client verify peer ca-cert " + a.CaCert + " crl " + a.Crl + " uri " + uri)
	Log(o)
	AssertContains(o, "connect error failed tls handshake")
	checkCleanup()
	stats := clientVpp.Vppctl("show quic stats")
	AssertEqual(uint64(1), quicStatTotal(stats, "Client handshake certificate failures"))
	AssertEqual(uint64(0), quicStatTotal(stats, "Client handshake other failures"))

	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 0")

	o = clientVpp.Vppctl("test tls client verify peer ca-cert " + a.CaCert + " uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	AssertNotContains(o, "failed tls handshake")

	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 1")
	checkCleanup()
}

func QuicAlpnMatchTest(s *QuicSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 3 uri quic://" + serverAddress))
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("show session verbose 2"))
	checkCleanup := quicCleanupCheck(5*time.Second, s.Containers.ClientVpp.VppInstance,
		s.Containers.ServerVpp.VppInstance)

	uri := "quic://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 3 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// selected based on 1:1 match
	AssertContains(o, "ALPN selected: h3")
	checkCleanup()
}

func QuicClientHelloRetryTest(s *QuicSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(serverVpp.Vppctl("test tls server uri quic://" + serverAddress))
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	o := clientVpp.Vppctl("test tls client uri quic://" + serverAddress)
	Log(o)
	AssertContains(o, "TLS version: 1.3")
	group := regexp.MustCompile(`Key agreement: ([^\r\n]+)`).FindStringSubmatch(o)
	AssertEqual(2, len(group), "Expected the client's initial key-share group")
	checkCleanup()

	serverGroup := "P-256"
	if strings.TrimSpace(group[1]) == "secp256r1" {
		serverGroup = "X25519"
	}
	Log("Initial client key share: " + strings.TrimSpace(group[1]) + "; server requires: " + serverGroup)
	o = serverVpp.Vppctl("app crypto add tls-profile app test_tls_server groups " + serverGroup)
	Log(o)
	AssertContains(o, "profile 0")

	serverAddress2 := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port2
	o = serverVpp.Vppctl("test tls server alpn-proto1 3 profile-index 0 uri quic://" + serverAddress2)
	Log(o)
	AssertNotContains(o, "failed")
	AssertNotContains(o, "error")
	checkCleanup = quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	o = clientVpp.Vppctl("test tls client alpn-proto1 2 alpn-proto2 3 uri quic://" + serverAddress2)
	Log(o)
	AssertNotContains(o, "connect error")
	AssertNotContains(o, "timeout")
	AssertContains(o, "ALPN selected: h3")
	AssertContains(o, "TLS version: 1.3")

	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 2")
	checkCleanup()
}

func QuicAlpnOverlapMatchTest(s *QuicSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 3 alpn-proto2 1 uri quic://" + serverAddress))
	checkCleanup := quicCleanupCheck(5*time.Second, s.Containers.ClientVpp.VppInstance,
		s.Containers.ServerVpp.VppInstance)

	uri := "quic://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 2 alpn-proto2 3 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// selected based on overlap
	AssertContains(o, "ALPN selected: h3")
	checkCleanup()
}

func QuicAlpnServerPriorityMatchTest(s *QuicSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 3 alpn-proto2 1 uri quic://" + serverAddress))
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("show session verbose 2"))
	checkCleanup := quicCleanupCheck(5*time.Second, s.Containers.ClientVpp.VppInstance,
		s.Containers.ServerVpp.VppInstance)

	uri := "quic://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 1 alpn-proto2 3 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// selected based on server priority
	AssertContains(o, "ALPN selected: h3")
	checkCleanup()
}

func QuicAlpnMismatchTest(s *QuicSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(serverVpp.Vppctl("test tls server alpn-proto1 2 alpn-proto2 1 uri quic://" + serverAddress))
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("show session verbose 2"))
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	uri := "quic://" + serverAddress
	o := clientVpp.Vppctl("test tls client alpn-proto1 3 alpn-proto2 4 uri " + uri)
	Log(o)
	AssertNotContains(o, "timeout")
	AssertNotContains(o, "ALPN selected")
	// connection refused on mismatch
	AssertContains(o, "connect error failed tls handshake")
	checkCleanup()
	clientStats := clientVpp.Vppctl("show quic stats")
	serverStats := serverVpp.Vppctl("show quic stats")
	AssertEqual(uint64(1), quicStatTotal(clientStats, "Client handshake ALPN failures"))
	AssertEqual(uint64(0), quicStatTotal(clientStats, "Client handshake other failures"))
	AssertEqual(uint64(1), quicStatTotal(serverStats, "Server handshake ALPN failures"))
	AssertEqual(uint64(0), quicStatTotal(serverStats, "Server handshake other failures"))
	// The server retains its UDP/QUIC listeners and the client has no sessions.
	o = serverVpp.Vppctl("show session verbose 2")
	Log(o)
	AssertContains(o, "active sessions 2", "server sessions not cleaned up")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 0")
	// no session on client
	o = clientVpp.Vppctl("show session verbose 2")
	Log(o)
	AssertContains(o, "no sessions")
}

func QuicAlpnEmptyServerListTest(s *QuicSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server uri quic://" + serverAddress))
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("show session verbose 2"))
	checkCleanup := quicCleanupCheck(5*time.Second, s.Containers.ClientVpp.VppInstance,
		s.Containers.ServerVpp.VppInstance)

	uri := "quic://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 3 alpn-proto2 2 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// no alpn negotiation
	AssertContains(o, "ALPN selected: none")
	checkCleanup()
}

func QuicAlpnEmptyClientListTest(s *QuicSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 3 alpn-proto2 1 uri quic://" + serverAddress))
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("show session verbose 2"))
	checkCleanup := quicCleanupCheck(5*time.Second, s.Containers.ClientVpp.VppInstance,
		s.Containers.ServerVpp.VppInstance)

	uri := "quic://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// no alpn negotiation
	AssertContains(o, "ALPN selected: none")
	checkCleanup()
}

func QuicFailedHandshakeTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := s.Interfaces.Tap.Ip4AddressString() + ":" + s.Ports.Http
	AssertContains(vpp.Vppctl("test tls server uri quic://"+serverAddress), "server started")
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)
	listenerSessions := vpp.Vppctl("show session")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := quic.DialAddr(
		ctx,
		serverAddress,
		&tls.Config{InsecureSkipVerify: true, SessionTicketsDisabled: true},
		// set QUIC version 2 because we want failed accept
		&quic.Config{Versions: []quic.Version{quic.Version2}},
	)
	AssertMatchError(err, context.DeadlineExceeded, "the unsupported QUIC version must time out")
	checkCleanup()
	stats := vpp.Vppctl("show quic stats")
	Expect(quicStatTotal(stats, "Unsupported QUIC version packets")).To(BeNumerically(">", 0))
	AssertEqual(uint64(0), quicStatTotal(stats, "Other QUIC Initial rejects"))
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(listenerSessions), "only the UDP and QUIC listeners should remain")
}

func QuicConnectFailureMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 2
	s.SetupTest()
	QuicConnectFailureTest(s)
}

func QuicConnectFailureTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	AssertEmpty(vpp.Vppctl("ip route add 192.0.2.1/32 via drop"))
	baseline := quicReadCleanupCounts(vpp.Vppctl("show quic verbose"))
	AssertEqual(uint64(0), baseline.EngineConnections)
	AssertEqual(uint64(0), baseline.EngineStreams)
	AssertEqual(uint64(0), baseline.AcceptTimers)
	AssertEqual(uint64(0), baseline.TxTimers)
	sessions := vpp.Vppctl("show session")
	cryptoContexts := vpp.Vppctl("show quic crypto context")

	// drop route make src address selection fail before connection is created
	for range 3 {
		o := vpp.Vppctl("test tls client uri quic://192.0.2.1/443")
		Log(o)
		AssertContains(o, "connect error no resolving interface")
		AssertNotContains(o, "timeout")
		AssertEqual(sessions, vpp.Vppctl("show session"), "failed connect must not leave sessions")
		AssertEqual(baseline, quicReadCleanupCounts(vpp.Vppctl("show quic verbose")),
			"synchronous connect failure must immediately release all QUIC resources")
		AssertEqual(cryptoContexts, vpp.Vppctl("show quic crypto context"),
			"failed connect must release the detached application's crypto context")
	}
	AssertEqual(uint64(3), quicStatTotal(vpp.Vppctl("show quic stats"), "UDP connect failures"))
}

func QuicAcceptTimeoutMWTest(s *NoTopoSuite) {
	const oversizedPacketSize = 1281 // QUIC_MAX_PACKET_SIZE + 1
	var quicConfig Stanza
	quicConfig.NewStanza("quic").Append("conn-timeout 3000").Close()
	s.CpusPerVppContainer = 2
	s.SetupTest(quicConfig)
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertContains(vpp.Vppctl("test tls server uri quic://"+serverAddress), "server started")
	baseline := quicReadCleanupCounts(vpp.Vppctl("show quic verbose"))
	AssertEqual(2, len(baseline.ContextsPerThread), "expected main thread and one worker")
	AssertEqual(uint64(0), baseline.EngineConnections)
	AssertEqual(uint64(0), baseline.EngineStreams)
	AssertEqual(uint64(0), baseline.AcceptTimers)
	AssertEqual(uint64(0), baseline.TxTimers)
	checkCleanup := quicCleanupCheck(8*time.Second, vpp)
	sessions := vpp.Vppctl("show session")

	remoteAddr, err := net.ResolveUDPAddr("udp4", serverAddress)
	AssertNil(err)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer socket.Close()

	pending := baseline
	pending.ContextsPerThread = append([]uint64(nil), baseline.ContextsPerThread...)
	pending.ContextsPerThread[1]++
	pending.AcceptTimers++
	for range 2 {
		n, err := socket.WriteToUDP(make([]byte, oversizedPacketSize), remoteAddr)
		AssertNil(err)
		AssertEqual(oversizedPacketSize, n)
		var output string
		Eventually(func() quicCleanupCounts {
			output = vpp.Vppctl("show quic verbose")
			return quicReadCleanupCounts(output)
		}, time.Second, 50*time.Millisecond).Should(Equal(pending),
			"expected one pending context and ACCEPT timer on the worker, without engine objects")
		AssertContains(output, "connections without engine: 1")
		AssertContains(output, "conn state OPENED: 1")

		checkCleanup()
		Eventually(func() string {
			return vpp.Vppctl("show session")
		}, time.Second, 100*time.Millisecond).Should(Equal(sessions),
			"expired UDP session must be removed while listeners remain")
	}
	AssertContains(vpp.Vppctl("show test tls server"), "accepted connections 0")
	stats := vpp.Vppctl("show quic stats")
	AssertEqual(uint64(2), quicStatTotal(stats, "Accept timeouts before QUIC Initial"))
	AssertEqual(uint64(2), quicStatTotal(stats, "Oversized RX UDP datagrams"))
	AssertEqual(uint64(0), quicStatTotal(stats, "Server handshake timeouts"))
}

func quicTimeoutSetup(s *NoTopoSuite) *VppInstance {
	var quicConfig Stanza
	quicConfig.NewStanza("quic").Append("conn-timeout 3000").Close()
	s.CpusPerVppContainer = 2
	s.SetupTest(quicConfig)
	return s.Containers.Vpp.VppInstance
}

func QuicHandshakeTimeoutMWTest(s *NoTopoSuite) {
	vpp := quicTimeoutSetup(s)
	// Keep the destination port bound throughout the test. A silent UDP peer
	// must not turn the QUIC timeout into an ICMP port-unreachable failure.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer sink.Close()
	uri := "quic://" + sink.LocalAddr().String()
	baseline := quicReadCleanupCounts(vpp.Vppctl("show quic verbose"))
	AssertEqual(2, len(baseline.ContextsPerThread))
	AssertEqual(uint64(0), baseline.EngineConnections)
	AssertEqual(uint64(0), baseline.EngineStreams)
	checkCleanup := quicCleanupCheck(8*time.Second, vpp)
	sessions := vpp.Vppctl("show session")
	cryptoContexts := vpp.Vppctl("show quic crypto context")

	pending := baseline
	pending.ContextsPerThread = append([]uint64(nil), baseline.ContextsPerThread...)
	pending.ContextsPerThread[1]++
	pending.EngineConnections++
	pending.TxTimers++
	var ptos uint64
	for i := range 2 {
		result := make(chan string, 1)
		go func() { result <- vpp.Vppctl("test tls client uri " + uri) }()
		var output string
		Eventually(func() quicCleanupCounts {
			output = vpp.Vppctl("show quic verbose")
			return quicReadCleanupCounts(output)
		}, 2*time.Second, 50*time.Millisecond).Should(Equal(pending),
			"expected a worker-owned engine connection and TX timer before handshake expiry")
		AssertContains(output, "conn state HANDSHAKE: 1")
		AssertNil(sink.SetReadDeadline(time.Now().Add(2 * time.Second)))
		packet := make([]byte, 2048)
		n, _, err := sink.ReadFromUDP(packet)
		AssertNil(err)
		Expect(n).To(BeNumerically(">=", 1200), "the silent peer must receive a QUIC Initial")

		Eventually(result, 12*time.Second).Should(Receive(&output))
		Log(output)
		AssertContains(output, "connect error failed tls handshake")
		AssertNotContains(output, "timeout", "the TLS test application's watchdog must not expire")
		checkCleanup()
		Eventually(func() string { return vpp.Vppctl("show session") },
			2*time.Second, 100*time.Millisecond).Should(Equal(sessions))
		AssertEqual(cryptoContexts, vpp.Vppctl("show quic crypto context"),
			"handshake timeout must release the client's crypto context")
		stats := vpp.Vppctl("show quic stats")
		totalPtos := quicStatTotal(stats, "QUIC probe timeouts (PTOs)")
		Expect(totalPtos).To(BeNumerically(">", ptos), "the silent peer must trigger probe timeouts")
		ptos = totalPtos
		// The engine can report idle expiry as a generic connection close.
		timeouts := quicStatTotal(stats, "Client handshake timeouts")
		other := quicStatTotal(stats, "Client handshake other failures")
		AssertEqual(uint64(i+1), timeouts+other, "count each failed attempt once")
	}
}

// Let quic-go resize the UDP buffers while keeping I/O on ReadFrom and WriteTo.
// Exposing the UDP message methods would let quic-go bypass the packet hooks.
type quicTestUDPSocket interface {
	net.PacketConn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type quicReplayPacketConn struct {
	quicTestUDPSocket
	packet chan []byte
}

func (c *quicReplayPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.quicTestUDPSocket.WriteTo(p, addr)
	// Capture a short-header datagram large enough for a stateless reset reply.
	if err == nil && len(p) >= 128 && p[0]&0x80 == 0 {
		select {
		case c.packet <- bytes.Clone(p):
		default:
		}
	}
	return n, err
}

func QuicStatelessResetCleanupTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	AssertContains(vpp.Vppctl("test tls server echo alpn-proto1 3 uri quic://"+address), "server started")
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)
	listenerSessions := vpp.Vppctl("show session")
	sessions := func() string { return vpp.Vppctl("show session") }
	resetsSent := func() uint64 {
		return quicStatTotal(vpp.Vppctl("show quic stats"), "TX stateless resets enqueued")
	}

	remote, err := net.ResolveUDPAddr("udp4", address)
	AssertNil(err)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer socket.Close()
	peer := &quicReplayPacketConn{quicTestUDPSocket: socket, packet: make(chan []byte, 1)}
	transport := &quic.Transport{Conn: peer}
	defer transport.Close()
	var tokenMu sync.Mutex
	tokens := make(map[quic.ConnectionID][16]byte)
	handshakeConfirmed := make(chan struct{})
	trace := http3TraceFunc(func(event qlogwriter.Event) {
		tokenMu.Lock()
		defer tokenMu.Unlock()
		switch e := event.(type) {
		case qlog.ConnectionStateUpdated:
			if e.State == qlog.ConnectionStateHandshakeConfirmed {
				close(handshakeConfirmed)
			}
		case qlog.ParametersSet:
			if e.Initiator == qlog.InitiatorRemote && e.StatelessResetToken != nil {
				tokens[e.InitialSourceConnectionID] = *e.StatelessResetToken
			}
		case qlog.PacketReceived:
			for _, frame := range e.Frames {
				if f, ok := frame.Frame.(*qlog.NewConnectionIDFrame); ok {
					tokens[f.ConnectionID] = f.StatelessResetToken
				}
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), defaultHttpTimeout)
	defer cancel()
	conn, err := transport.Dial(ctx, remote,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{Versions: []quic.Version{quic.Version1}, DisablePathMTUDiscovery: true,
			Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }})
	AssertNil(err)
	defer conn.CloseWithError(0, "test complete")
	// Confirmation discards the handshake keys, so the payload starts in a short-header datagram.
	Eventually(handshakeConfirmed, defaultHttpTimeout).Should(BeClosed(), "QUIC handshake confirmation")
	stream, err := conn.OpenStream()
	AssertNil(err)
	AssertNil(stream.SetDeadline(time.Now().Add(defaultHttpTimeout)))
	payload := bytes.Repeat([]byte("stateless reset replay"), 16)
	_, err = stream.Write(payload)
	AssertNil(err)
	AssertNil(stream.Close())
	echo, err := io.ReadAll(stream)
	AssertNil(err)
	AssertEqual(payload, echo)
	var packet []byte
	Eventually(peer.packet, defaultHttpTimeout).Should(Receive(&packet))

	AssertNil(conn.CloseWithError(0, "test complete"))
	checkCleanup()
	Eventually(sessions, 5*time.Second, 100*time.Millisecond).Should(Equal(listenerSessions))
	AssertNil(transport.Close())

	// A short header carries the destination CID immediately after its first byte.
	// Use the token VPP advertised for that CID, which can change after the handshake.
	var expectedToken [16]byte
	cidLength := 0
	tokenMu.Lock()
	for id, token := range tokens {
		if id.Len() > cidLength && bytes.HasPrefix(packet[1:], id.Bytes()) {
			cidLength = id.Len()
			expectedToken = token
		}
	}
	tokenMu.Unlock()
	Expect(cidLength).To(BeNumerically(">", 0), "stateless reset token for the replayed destination CID")

	// Replay from the original UDP address after the old connection has retired.
	before := resetsSent()
	n, err := socket.WriteToUDP(packet, remote)
	AssertNil(err)
	AssertEqual(len(packet), n)
	AssertNil(socket.SetReadDeadline(time.Now().Add(defaultHttpTimeout)))
	reply := make([]byte, len(packet))
	for {
		n, from, err := socket.ReadFromUDP(reply)
		AssertNil(err, "waiting for the stateless reset matching the replayed destination CID")
		if from.String() == remote.String() && n >= 21 && n < len(packet) && reply[0]&0xc0 == 0x40 &&
			bytes.HasSuffix(reply[:n], expectedToken[:]) {
			break
		}
	}
	AssertEqual(before+1, resetsSent())
	checkCleanup()
	Eventually(sessions, 5*time.Second, 100*time.Millisecond).Should(Equal(listenerSessions))
}

// A client half-open migrates with its connection to the worker that owns the
// UDP session. The client detaching before the handshake completes must close
// the connection.
func QuicMigratedHandshakeDetachMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	vpp := s.Containers.Vpp.VppInstance
	// Connects start on the first worker. Receive on the second one, so the
	// peer's first packet migrates the UDP session and QUIC connection.
	AssertEmpty(vpp.Vppctl("set interface rx-placement " + s.Interfaces.Tap.VppName() +
		" queue 0 worker 1"))
	// Keep the port bound, so the host does not answer with ICMP unreachables.
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer peer.Close()
	uri := "quic://" + peer.LocalAddr().String()
	baseline := quicReadCleanupCounts(vpp.Vppctl("show quic verbose"))
	AssertEqual(3, len(baseline.ContextsPerThread), "expected main thread and two workers")
	AssertEqual(uint64(0), baseline.EngineConnections)
	checkCleanup := quicCleanupCheck(8*time.Second, vpp)
	sessions := vpp.Vppctl("show session")
	cryptoContexts := vpp.Vppctl("show quic crypto context")

	result := make(chan string, 1)
	go func() { result <- vpp.Vppctl("test tls client uri " + uri) }()

	AssertNil(peer.SetReadDeadline(time.Now().Add(2 * time.Second)))
	packet := make([]byte, 2048)
	n, client, err := peer.ReadFromUDP(packet)
	AssertNil(err)
	Expect(n).To(BeNumerically(">=", 1200), "the peer must receive a QUIC Initial")
	// QUIC drops this datagram, so the handshake stays pending, but the UDP
	// session and the connection move to the second worker.
	_, err = peer.WriteToUDP([]byte{0}, client)
	AssertNil(err)

	migrated := baseline
	migrated.ContextsPerThread = append([]uint64(nil), baseline.ContextsPerThread...)
	migrated.ContextsPerThread[2]++
	migrated.EngineConnections++
	migrated.TxTimers++
	var output string
	Eventually(func() quicCleanupCounts {
		output = vpp.Vppctl("show quic verbose")
		return quicReadCleanupCounts(output)
	}, 2*time.Second, 50*time.Millisecond).Should(Equal(migrated),
		"expected the pending connection on the second worker")
	AssertContains(output, "conn state HANDSHAKE: 1")

	// The handshake never completes, so the test client gives up and detaches
	Eventually(result, 12*time.Second).Should(Receive(&output))
	Log(output)
	AssertContains(output, "timeout")
	checkCleanup()
	Eventually(func() string { return vpp.Vppctl("show session") },
		2*time.Second, 100*time.Millisecond).Should(Equal(sessions))
	AssertEqual(cryptoContexts, vpp.Vppctl("show quic crypto context"),
		"detach must release the client's crypto context")
}

// Keep the socket alive while making the peer disappear in both directions.
// This suppresses QUIC close packets as well as ordinary traffic.
type quicDropPacketConn struct {
	quicTestUDPSocket
	drop atomic.Bool
}

func (c *quicDropPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.quicTestUDPSocket.ReadFrom(p)
		if err != nil || !c.drop.Load() {
			return n, addr, err
		}
	}
}

func (c *quicDropPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.quicTestUDPSocket.WriteTo(p, addr)
}

func QuicIdleTimeoutMWTest(s *NoTopoSuite) {
	vpp := quicTimeoutSetup(s)
	address := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	remoteAddr, err := net.ResolveUDPAddr("udp4", address)
	AssertNil(err)
	AssertContains(vpp.Vppctl("test tls server alpn-proto1 3 uri quic://"+address), "server started")
	baseline := quicReadCleanupCounts(vpp.Vppctl("show quic verbose"))
	AssertEqual(2, len(baseline.ContextsPerThread))
	checkCleanup := quicCleanupCheck(8*time.Second, vpp)
	sessions := vpp.Vppctl("show session")
	cryptoContexts := vpp.Vppctl("show quic crypto context")
	live := baseline
	live.ContextsPerThread = append([]uint64(nil), baseline.ContextsPerThread...)
	live.ContextsPerThread[1] += 2 // connection and stream
	live.EngineConnections++
	live.EngineStreams++
	live.TxTimers++

	const payload = "keep this stream open until the connection times out"
	for cycle, drop := range []bool{false, true} {
		func() {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
			AssertNil(err)
			defer socket.Close()
			peer := &quicDropPacketConn{quicTestUDPSocket: socket}
			transport := &quic.Transport{Conn: peer}
			defer transport.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := transport.Dial(ctx, remoteAddr,
				&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
				&quic.Config{Versions: []quic.Version{quic.Version1},
					HandshakeIdleTimeout: 10 * time.Second, MaxIdleTimeout: 30 * time.Second,
					KeepAlivePeriod: 0})
			AssertNil(err)
			defer conn.CloseWithError(0, "test complete")
			stream, err := conn.OpenStream()
			AssertNil(err)
			_, err = stream.Write([]byte(payload))
			AssertNil(err)
			Eventually(func() string { return vpp.Vppctl("show test tls server") },
				2*time.Second, 100*time.Millisecond).
				Should(MatchRegexp(`(?m)^received bytes ` + strconv.Itoa((cycle+1)*len(payload)) + `\r?$`))
			var output string
			Eventually(func() quicCleanupCounts {
				output = vpp.Vppctl("show quic verbose")
				return quicReadCleanupCounts(output)
			}, 2*time.Second, 50*time.Millisecond).Should(Equal(live),
				"expected a live worker-owned connection, open stream and TX timer")
			AssertContains(output, "conn state READY: 1")
			AssertNil(context.Cause(conn.Context()), "peer must remain connected until the timeout scenario starts")
			Log("waiting for QUIC idle timeout, silently dropping peer packets: %t", drop)
			peer.drop.Store(drop)

			// Neither the stream nor its parent is closed by the test until all
			// VPP resources have returned to baseline through timer expiry.
			checkCleanup()
			Eventually(conn.Context().Done(), 8*time.Second).Should(BeClosed())
			Expect(context.Cause(conn.Context())).To(BeAssignableToTypeOf(&quic.IdleTimeoutError{}))
			Eventually(func() string { return vpp.Vppctl("show session") },
				2*time.Second, 100*time.Millisecond).Should(Equal(sessions))
			AssertEqual(cryptoContexts, vpp.Vppctl("show quic crypto context"),
				"idle timeout must retain only the listener's crypto context reference")
		}()
	}
}

func QuicRxDatagramSizeTest(s *NoTopoSuite) {
	const maxPacketSize = 1280 // QUIC_MAX_PACKET_SIZE in quic/quic.h.
	vpp := s.Containers.Vpp.VppInstance
	serverAddress := net.JoinHostPort(s.VppAddr(), s.Ports.Http)
	o := vpp.Vppctl("test tls server alpn-proto1 3 uri quic://" + serverAddress)
	Log(o)
	AssertContains(o, "server started")
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)
	listenerSessions := vpp.Vppctl("show session")

	oversizedDatagrams := func() uint64 {
		return quicStatTotal(vpp.Vppctl("show quic stats"), "Oversized RX UDP datagrams")
	}
	AssertEqual(uint64(0), oversizedDatagrams())

	remoteAddr, err := net.ResolveUDPAddr("udp4", serverAddress)
	AssertNil(err)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(s.HostAddr())})
	AssertNil(err)
	defer socket.Close()

	// Stay within the IP MTU to exercise the QUIC guard without fragmentation.
	oversizedSizes := []int{maxPacketSize + 1, 1472, maxPacketSize + 1}
	var payloadBytes uint64
	for _, size := range oversizedSizes {
		n, err := socket.WriteToUDP(make([]byte, size), remoteAddr)
		AssertNil(err)
		AssertEqual(size, n)
		payloadBytes += uint64(n)
	}
	Eventually(oversizedDatagrams, 5*time.Second, 100*time.Millisecond).
		Should(Equal(uint64(len(oversizedSizes))), "oversized UDP datagrams were not counted")
	stats := vpp.Vppctl("show quic stats")
	AssertEqual(uint64(len(oversizedSizes)), quicStatTotal(stats, "RX UDP datagrams"))
	AssertEqual(payloadBytes, quicStatTotal(stats, "RX UDP payload bytes"))
	AssertEqual(uint64(0), quicStatTotal(stats, "RX decoded QUIC packets"))
	o = vpp.Vppctl("show quic verbose")
	AssertContains(o, "connections without engine: 1")
	AssertContains(o, "conn state OPENED: 1")
	AssertContains(o, "active timers: ACCEPT 1 TX 0")

	// Reuse the same UDP flow to verify the rejected datagrams were consumed and
	// a valid Initial datagram exactly at the size limit is still accepted.
	transport := quic.Transport{Conn: socket}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, remoteAddr,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, SessionTicketsDisabled: true},
		&quic.Config{
			Versions:                []quic.Version{quic.Version1},
			InitialPacketSize:       maxPacketSize,
			DisablePathMTUDiscovery: true,
		})
	AssertNil(err)
	defer conn.CloseWithError(0, "test complete")
	Eventually(func() string {
		return vpp.Vppctl("show test tls server")
	}, 5*time.Second, 100*time.Millisecond).Should(ContainSubstring("accepted connections 1"))
	AssertEqual(uint64(len(oversizedSizes)), oversizedDatagrams())
	AssertNil(conn.CloseWithError(0, "test complete"))
	checkCleanup()
	AssertEqual(uint64(len(oversizedSizes)), oversizedDatagrams())
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(listenerSessions))
}

func QuicCryptoContextTest(s *NoTopoSuite) {
	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("show quic"))
	serverAddress := s.Interfaces.Tap.Ip4AddressString() + ":" + s.Ports.Http
	Log(vpp.Vppctl("test tls server uri quic://" + serverAddress))
	o := vpp.Vppctl("show quic crypto context")
	Log(o)
	AssertContains(o, "[0][test_tls_server n_sub: 1, ckpair: 1]")
	AssertNotContains(o, "[verify: ")
	AssertNotContains(o, "[tls_profile: ")

	// add second listener which should use same quic crypto context
	serverAddress2 := s.Interfaces.Tap.Ip4AddressString() + ":" + s.Ports.NginxServer
	Log(vpp.Vppctl("test tls server use-last-ckpair uri quic://" + serverAddress2))
	o = vpp.Vppctl("show quic crypto context")
	Log(o)
	AssertContains(o, "[0][test_tls_server n_sub: 2, ckpair: 1]")

	// add third listener with alpn proto set which should use new quic crypto context
	serverAddress3 := s.Interfaces.Tap.Ip4AddressString() + ":" + s.Ports.CutThru
	Log(vpp.Vppctl("test tls server use-last-ckpair alpn-proto1 3 uri quic://" + serverAddress3))
	o = vpp.Vppctl("show quic crypto context")
	Log(o)
	AssertContains(o, "[0][test_tls_server n_sub: 2, ckpair: 1]")
	AssertContains(o, "[1][test_tls_server n_sub: 1, ckpair: 1]")

	// add fourth listener with tls profile which should use new quic crypto context
	o = vpp.Vppctl("app crypto add tls-profile app test_tls_server " +
		"ciphersuites TLS_AES_256_GCM_SHA384")
	Log(o)
	AssertNotContains(o, "error")
	AssertContains(o, "profile 0")
	serverAddress4 := s.Interfaces.Tap.Ip4AddressString() + ":" + s.Ports.NginxServerSsl
	Log(vpp.Vppctl("test tls server profile-index 0 uri quic://" + serverAddress4))
	o = vpp.Vppctl("show quic crypto context")
	Log(o)
	AssertContains(o, "[0][test_tls_server n_sub: 2, ckpair: 1]")
	AssertContains(o, "[1][test_tls_server n_sub: 1, ckpair: 1]")
	AssertContains(o, "[2][test_tls_server n_sub: 1, ckpair: 2][tls_profile: 0]")
	listenerSessions := vpp.Vppctl("show session")
	checkCleanup := quicCleanupCheck(5*time.Second, vpp)

	// start anonther app which should use it own quic crypto context
	serverAddress5 := s.Interfaces.Tap.Ip4AddressString() + ":" + s.Ports.NginxHttp3
	Log(vpp.Vppctl("vperf server fifo-size 8k uri quic://" + serverAddress5))
	o = vpp.Vppctl("show quic crypto context")
	Log(o)
	AssertContains(o, "[3][vperf_srv_builtin n_sub: 1")

	// remove app to test cleanup
	Log(vpp.Vppctl("vperf server stop"))
	checkCleanup()
	o = vpp.Vppctl("show quic crypto context")
	Log(o)
	AssertNotContains(o, "[3][vperf_srv_builtin n_sub: 1")
	AssertContains(o, "[0][test_tls_server n_sub: 2, ckpair: 1]")
	AssertContains(o, "[1][test_tls_server n_sub: 1, ckpair: 1]")
	AssertContains(o, "[2][test_tls_server n_sub: 1, ckpair: 2][tls_profile: 0]")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(
		ctx,
		serverAddress3,
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, SessionTicketsDisabled: true},
		&quic.Config{},
	)
	AssertNil(err)
	defer conn.CloseWithError(0, "test complete")
	readyConnection := regexp.MustCompile(`(?m)^\[\d+:\d+\]\[Q\] conn [^\r\n]*\bESTABLISHED\b`)
	Eventually(func() string {
		o = vpp.Vppctl("show session verbose 2")
		return o
	}, defaultHttpTimeout, 100*time.Millisecond).Should(And(
		Not(ContainSubstring("Verbose output suppressed")),
		WithTransform(func(output string) []string { return readyConnection.FindAllString(output, -1) }, HaveLen(1)),
		ContainSubstring("alpn-selected: h3 crctx: 1"),
	))
	Log(o)
	AssertNil(conn.CloseWithError(0, "test complete"))
	checkCleanup()
	Eventually(func() string { return vpp.Vppctl("show session") }, defaultHttpTimeout, 100*time.Millisecond).
		Should(Equal(listenerSessions))
}

func quicBuiltinVperf(s *QuicSuite, uni bool) {
	expr := `(\d+\.\d)-(\d+.\d)\s+(\d+\.\d+)[KMG]\s+0\s+\d+\.\d+[KMG]b/s\s+(\d?\.\d+)ms`
	if uni {
		expr = `(\d+\.\d)-(\d+.\d)\s+(\d+\.\d+)[KMG]\s+(\d+\.\d+)[KMG]\s+\d+\.\d+[KMG]b/s\s+(\d?\.\d+)ms`
	}
	regex := regexp.MustCompile(expr)
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance

	Log(serverVpp.Vppctl("vperf server " +
		" uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1))
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	cmd := "vperf client run-time 30 report-interval "
	if uni {
		cmd += "echo-bytes "
	}
	cmd += "uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1

	o := clientVpp.Vppctl(cmd)
	Log(o)
	if regex.MatchString(o) {
		matches := regex.FindAllStringSubmatch(o, -1)
		// check if all intervals have non-zero TX bytes
		AssertEqual(30, len(matches))
	} else {
		AssertEmpty("invalid vperf client output")
	}
	checkCleanup()
}

func QuicBuiltinVperfZeroCopyTest(s *QuicSuite) {
	quicBuiltinVperf(s, false)
}

func QuicBuiltinVperfBidirectionalZeroCopyTest(s *QuicSuite) {
	quicBuiltinVperf(s, true)
}

func QuicBuiltinVperfTest(s *QuicSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance

	Log(serverVpp.Vppctl("vperf server " +
		" uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1))
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	cmd := "vperf client test-bytes bytes 8388601 "
	cmd += "uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1

	o := clientVpp.Vppctl(cmd)
	Log(o)
	AssertNotContains(o, "failed")
	checkCleanup()
}

func QuicBuiltinVperfBidirectionalTest(s *QuicSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance

	Log(serverVpp.Vppctl("vperf server " +
		" uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1))
	checkCleanup := quicCleanupCheck(5*time.Second, clientVpp, serverVpp)

	cmd := "vperf client echo-bytes test-bytes bytes 8388608 "
	cmd += "uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1

	o := clientVpp.Vppctl(cmd)
	Log(o)
	AssertNotContains(o, "failed")
	checkCleanup()
}

func QuicCpsMWTest(s *QuicSuite) {
	var memoryConfig Stanza
	memoryConfig.NewStanza("memory").Append("main-heap-size 2G").Close()
	var quicConfig Stanza
	quicConfig.NewStanza("quic").Append("fifo-size 4k").Append("first-segment-size 134217728").Close()
	s.CpusPerVppContainer = 2
	s.SetupTest(memoryConfig, quicConfig)

	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance

	Log(serverVpp.Vppctl("vperf server fifo-size 4k" +
		" uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1))
	checkCleanup := quicCleanupCheck(35*time.Second, clientVpp, serverVpp)

	// syn-timeout must be less than quic connection timeout (30 seconds)
	o := clientVpp.Vppctl("vperf client nclients 10000 bytes 64 syn-timeout 27 fifo-size 4k" +
		" uri quic://" + s.Interfaces.Server.Ip4AddressString() + "/" + s.Ports.Port1)
	Log(o)
	checkCleanup()
	Log(serverVpp.Vppctl("show quic"))
	Log(clientVpp.Vppctl("show quic"))
	Log(serverVpp.Vppctl("show quic crypto context"))
	Log(clientVpp.Vppctl("show quic crypto context"))
	Log(serverVpp.Vppctl("show error"))
	Log(clientVpp.Vppctl("show error"))
}

func QuicReorderTest(s *QuicSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	clientVpp.Vppctl("set nsim poll-main-thread delay 0.1 ms bandwidth 10 gbps packet-size 1460 packets-per-drop 100 packets-per-reorder 5")
	clientVpp.Vppctl("nsim output-feature enable-disable " + s.Interfaces.Client.VppName())
	Log(clientVpp.Vppctl("show nsim"))

	serverVpp.Vppctl("set nsim poll-main-thread delay 0.1 ms bandwidth 10 gbps packet-size 1460 packets-per-drop 100 packets-per-reorder 5")
	serverVpp.Vppctl("nsim output-feature enable-disable " + s.Interfaces.Server.VppName())
	Log(serverVpp.Vppctl("show nsim"))

	quicBuiltinVperf(s, true)
	Expect(quicStatTotal(clientVpp.Vppctl("show quic stats"), "QUIC packets marked lost")).
		To(BeNumerically(">", 0))
	Log(serverVpp.Vppctl("show session verbose 2"))
	Log(clientVpp.Vppctl("show session verbose 2"))
	Log(serverVpp.Vppctl("show error"))
	Log(clientVpp.Vppctl("show error"))
}
