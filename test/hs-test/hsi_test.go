package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	. "fd.io/hs-test/infra"
	tcpharness "fd.io/hs-test/infra/tcpharness"
	. "github.com/onsi/ginkgo/v2"
)

func init() {
	RegisterHsiSuite("HsiSuiteTcpProxy", HsiTransparentProxyTest, HsiProxyLiteOffloadTest,
		HsiProxyLiteRepeatedOffloadTest, HsiProxyLiteDrainOffloadTest,
		HsiProxyLiteClientAbortTest, HsiProxyLiteIpv6OffloadTest, HsiProxyLiteIpv6DrainOffloadTest,
		HsiProxyLiteDrainCacheOverflowTest, HsiProxyLiteDrainTimeoutTest,
		HsiProxyLiteDrainTransportClosedTest, HsiProxyLiteLossTest, HsiProxyLiteDrainActiveSenderTest,
		HsiProxyLiteClientCloseWhileConnectingTest, HsiProxyLiteDrainTransportDeletedTest,
		HsiProxyLiteDrainRtoTest)
	RegisterHsiSuite("HsiSuiteUdpProxy", HsiProxyLiteUdpConnectedTest, HsiProxyLiteUdpIpv6ConnectedTest,
		HsiProxyLiteUdpDrainOffloadTest, HsiProxyLiteUdpIdleDisabledTest,
		HsiProxyLiteUdpIdleTimeoutTest, HsiProxyLiteUdpIpv6IdleTimeoutTest,
		HsiProxyLiteUdpDrainCacheOverflowTest, HsiProxyLiteUdpDrainTimeoutTest,
		HsiProxyLiteUdpDrainIcmpTest)
	RegisterHsiSuite("HsiSuiteTcpTracker", HsiTrackerTcpFinTest, HsiTrackerTcpHalfCloseTest,
		HsiTrackerTcpHalfCloseTimeoutTest, HsiTrackerTcpIdleTimeoutTest,
		HsiTrackerTcpIdleTrackArgTest, HsiTrackerTcpIdleDisabledTest,
		HsiTrackerTcpInvalidRstTest, HsiTrackerTcpFinDuplicateTest, HsiTrackerTcpFinRetransmitTest,
		HsiTrackerTcpOptionRewriteTest, HsiTrackerTcpDrainedRstTest)
	RegisterHsiMWTests(HsiProxyLiteOffloadMWTest, HsiProxyLiteRepeatedOffloadMWTest,
		HsiProxyLiteDrainOffloadMWTest,
		HsiProxyLiteUdpConnectedMWTest, HsiProxyLiteUdpDrainOffloadMWTest,
		HsiProxyLiteUdpIdleTimeoutMWTest, HsiProxyLiteUdpRepeatedMigrationIdleMWTest,
		HsiProxyLiteDrainOffloadLoadMWTest, HsiProxyLiteDrainTransportClosedMWTest,
		HsiProxyLiteNoOffloadMWTest)
}

func HsiTransparentProxyTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("set interface feature " + s.Interfaces.Client.VppName() + " hsi4-in arc ip4-unicast"))
	Log(vpp.Vppctl("set interface feature " + s.Interfaces.Server.VppName() + " hsi4-in arc ip4-unicast"))
	Log(vpp.Vppctl("test proxy server server-uri tcp://0.0.0.0:%d client-uri tcp://%s:%d",
		s.Ports.Server, s.ServerAddr(), s.Ports.Server))

	query := "httpTestFile"
	finished := make(chan error, 1)
	defer os.Remove(query)
	go func() {
		defer GinkgoRecover()
		StartWget(finished, s.ServerAddr(), strconv.Itoa(int(s.Ports.Server)), query, s.NetNamespaces.Client)
	}()
	AssertNil(<-finished)
}

func startCurlHttpRequest(uri, netNs, expectedRespCode string, timeout int, args ...string) <-chan error {
	finished := make(chan error, 1)
	go func() {
		defer GinkgoRecover()
		StartCurl(finished, uri, netNs, expectedRespCode, timeout, args)
	}()
	return finished
}

func runCurlIgnoreResult(uri, netNs string, timeout int, args ...string) string {
	c := []string{"curl", "-v", "-s", "-k", "--max-time", strconv.Itoa(timeout), "-o",
		"/dev/null", "--noproxy", "*"}
	c = append(c, args...)
	c = append(c, uri)
	cmd := CommandInNetns(c, netNs)
	Log(cmd)
	output, err := cmd.CombinedOutput()
	if err != nil {
		Log("curl exited with expected/allowed error: %v", err)
	}
	Log(string(output))
	return string(output)
}

func runHsiProxyLiteOffloadTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/64B", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 20)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 1")
	AssertContains(output, "failed 0")

	AssertProxyLiteSessionsCleaned(s)
	AssertProxyLiteHsiCleanups(vpp, 2)
}

func HsiProxyLiteOffloadTest(s *HsiSuite) {
	runHsiProxyLiteOffloadTest(s)
}

func HsiProxyLiteOffloadMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runHsiProxyLiteOffloadTest(s)
}

func runHsiProxyLiteRepeatedOffloadTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	for i := 1; i <= 3; i++ {
		uri := fmt.Sprintf("http://%s:%d/64B?repeat=%d", s.ServerAddr(), s.Ports.Server, i)
		finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 20)
		WaitProxyLiteTrackedCount(vpp, i, func() {})
		AssertNil(<-finished)
	}

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 3")
	AssertContains(output, "failed 0")

	AssertProxyLiteSessionsCleanedCount(s, 6)
}

func HsiProxyLiteRepeatedOffloadTest(s *HsiSuite) {
	runHsiProxyLiteRepeatedOffloadTest(s)
}

func HsiProxyLiteRepeatedOffloadMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runHsiProxyLiteRepeatedOffloadTest(s)
}

func HsiProxyLiteIpv6OffloadTest(s *HsiSuite) {
	s.SetupNginxServerIp6()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp6("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/64B", HsiUriHost(s.ServerAddr6()), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 20)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 1")
	AssertContains(output, "failed 0")

	hsi := AssertHsiTcpCleaned(vpp, 2)
	Log(hsi)
}

func runHsiProxyLiteDrainOffloadTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload", "fifo-size 4k")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-upload", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 60,
		"-T", uploadFileName, "-H", "Expect:", "--limit-rate", "256k")

	WaitProxyLitePendingRx(vpp)
	unblock()
	WaitProxyLiteTracked(vpp, func() {})

	AssertNil(<-finished)

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 1")
	AssertContains(output, "failed 0")
	hsi := WaitHsiCounterAtLeast(vpp, "tcp-drain-completed", 2)
	Log(hsi)

	AssertProxyLiteSessionsCleaned(s)
}

func HsiProxyLiteDrainOffloadTest(s *HsiSuite) {
	runHsiProxyLiteDrainOffloadTest(s)
}

func HsiProxyLiteDrainOffloadMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runHsiProxyLiteDrainOffloadTest(s)
}

// Many pairs with sessions on different workers drain at the same time, so
// sessions waiting for commit rpcs run drain checks while their peers commit
// and free their fifos
func HsiProxyLiteDrainOffloadLoadMWTest(s *HsiSuite) {
	const flows = 32

	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload", "fifo-size 4k")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	var finished []<-chan error
	for i := range flows {
		uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-load-%d", s.ServerAddr(),
			s.Ports.Server, i)
		finished = append(finished, startCurlHttpRequest(uri, s.NetNamespaces.Client, "201",
			60, "-T", uploadFileName, "-H", "Expect:", "--limit-rate", "256k"))
	}

	WaitProxyLitePendingRxSessions(vpp, flows)
	unblock()
	WaitProxyLiteTrackedCount(vpp, flows, func() {})
	for _, f := range finished {
		AssertNil(<-f)
	}

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "failed 0")
	hsi := WaitHsiCounterAtLeast(vpp, "tcp-drain-completed", 2*flows)
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-drain-stalled"))
	AssertEqual(0, HsiCounterValue(hsi, "tcp-track-peer-rpc-failed"))
	AssertProxyLiteSessionsCleanedCount(s, 2*flows)
}

func HsiProxyLiteIpv6DrainOffloadTest(s *HsiSuite) {
	s.SetupNginxServerIp6()
	vpp := s.Containers.Vpp.VppInstance
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp6("hsi-offload", "fifo-size 4k")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-ipv6-upload",
		HsiUriHost(s.ServerAddr6()), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 60,
		"-T", uploadFileName, "-H", "Expect:", "--limit-rate", "256k")

	WaitProxyLitePendingRx(vpp)
	unblock()
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)

	hsi := WaitHsiCounterAtLeast(vpp, "tcp-drain-completed", 2)
	Log(hsi)
	hsi = AssertHsiTcpCleaned(vpp, 2)
	Log(hsi)
}

func runHsiProxyLiteUdpConnectedTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteUdp4("hsi-offload", "fifo-size 4k")

	finished := StartHsiUdpEchoClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		time.Second, "hsi-udp-warm", "hsi-udp-first", "hsi-udp-second")
	WaitProxyLiteTracked(vpp, func() {})
	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)
	AssertContains(result.Output, "hsi-udp-second")

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 1")
	AssertContains(output, "failed 0")

	hsi := WaitHsiCounterAtLeast(vpp, "udp-track-accepted", 1)
	Log(hsi)
}

func HsiProxyLiteUdpConnectedTest(s *HsiSuite) {
	runHsiProxyLiteUdpConnectedTest(s)
}

func HsiProxyLiteUdpIpv6ConnectedTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr6(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteUdp6("hsi-offload", "fifo-size 4k")

	finished := StartHsiUdpEchoClient(s.ServerAddr6(), s.Ports.Server, s.NetNamespaces.Client,
		time.Second, "hsi-udp-ipv6-warm", "hsi-udp-ipv6-first", "hsi-udp-ipv6-second")
	WaitProxyLiteTracked(vpp, func() {})
	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)
	AssertContains(result.Output, "hsi-udp-ipv6-second")

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 1")
	AssertContains(output, "failed 0")

	hsi := WaitHsiCounterAtLeast(vpp, "udp-track-accepted", 1)
	Log(hsi)
}

func setupHsiUdpMigrationTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()

	// SetupTest steers client and server ingress to separate workers.
	vpp := s.Containers.Vpp.VppInstance
	AssertEqual(2, vpp.CpuConfig.NumWorkers)
	Log(vpp.Vppctl("show interface rx-placement"))
}

func HsiProxyLiteUdpConnectedMWTest(s *HsiSuite) {
	setupHsiUdpMigrationTest(s)

	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteUdp4("hsi-offload", "fifo-size 4k")

	for i := 0; i < 8; i++ {
		second := fmt.Sprintf("hsi-udp-second-%d", i)
		finished := StartHsiUdpEchoClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
			time.Second, fmt.Sprintf("hsi-udp-warm-%d", i), fmt.Sprintf("hsi-udp-first-%d", i),
			second)
		WaitProxyLiteTrackedCount(vpp, i+1, func() {})
		result := <-finished
		Log(result.Output)
		AssertNil(result.Err, result.Output)
		AssertContains(result.Output, second)

		hsi := vpp.Vppctl("show hsi")
		if HsiCounterValue(hsi, "udp-track-migrated") > 0 {
			Log(hsi)
			return
		}
	}

	hsi := vpp.Vppctl("show hsi")
	Log(hsi)
	AssertFail("expected at least one tracked UDP migration")
}

func runHsiProxyLiteUdpDrainOffloadTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteUdp4("hsi-offload", "fifo-size 4k")

	finished := StartHsiUdpEchoClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		time.Second, "hsi-udp-drain-warm", "hsi-udp-drain-first", "hsi-udp-drain-second")
	WaitProxyLiteTracked(vpp, func() {})
	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)
	AssertContains(result.Output, "hsi-udp-drain-second")

	hsi := WaitHsiCounterAtLeast(vpp, "udp-track-accepted", 1)
	Log(hsi)
	hsi = WaitHsiCounterAtLeast(vpp, "udp-drain-started", 2)
	Log(hsi)
	hsi = AssertHsiUdpDrainCompleted(vpp)
	Log(hsi)
}

func HsiProxyLiteUdpDrainOffloadTest(s *HsiSuite) {
	runHsiProxyLiteUdpDrainOffloadTest(s)
}

func HsiProxyLiteUdpDrainOffloadMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runHsiProxyLiteUdpDrainOffloadTest(s)
}

func HsiProxyLiteUdpDrainCacheOverflowTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp drain-cache max-packets 1"))
	s.StartProxyLiteUdp4("hsi-offload-stall", "fifo-size 4k")

	finished := SendHsiUdpDatagrams(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		300*time.Millisecond, "hsi-udp-overflow-warm", "hsi-udp-overflow-1",
		"hsi-udp-overflow-2", "hsi-udp-overflow-3", "hsi-udp-overflow-4")
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil((<-finished).Err)

	hsi := WaitHsiCounterAtLeast(vpp, "udp-drain-cache-overflow", 1)
	Log(hsi)
	hsi = WaitHsiCounterAtLeast(vpp, "udp-drain-cache-dropped", 1)
	Log(hsi)
	hsi = AssertHsiUdpCleaned(vpp, 2)
	Log(hsi)
}

func HsiProxyLiteUdpDrainTimeoutTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp drain-timeout 1"))
	s.StartProxyLiteUdp4("hsi-offload-stall", "fifo-size 4k")

	finished := SendHsiUdpDatagrams(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		0, "hsi-udp-timeout-warm")
	AssertNil((<-finished).Err)
	WaitProxyLiteTracked(vpp, func() {})

	hsi := WaitHsiCounterAtLeast(vpp, "udp-drain-stalled", 1)
	Log(hsi)
	hsi = AssertHsiUdpCleaned(vpp, 2)
	Log(hsi)
}

// HsiProxyLiteUdpDrainIcmpTest checks that udp closing a draining connection on
// an icmp error cleans up the pair
func HsiProxyLiteUdpDrainIcmpTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp drain-timeout 30"))
	s.StartProxyLiteUdp4("hsi-offload-stall", "fifo-size 4k")

	finished := SendHsiUdpDatagrams(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		0, "hsi-udp-icmp-warm")
	AssertNil((<-finished).Err)
	WaitProxyLiteTracked(vpp, func() {})
	Log(WaitHsiCounterAtLeast(vpp, "udp-drain-started", 2))

	s.SendServerIcmpPortUnreachable()
	Log(WaitHsiCounterAtLeast(vpp, "udp-drain-transport-closed", 1))
	hsi := AssertHsiUdpCleaned(vpp, 2)
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "udp-drain-stalled"))
	AssertProxyLiteHsiCleanups(vpp, 2)

	sessions := vpp.Vppctl("show session verbose")
	Log(sessions)
	AssertNotContains(sessions, fmt.Sprintf("->%s:%d", s.ServerAddr(), s.Ports.Server))
	AssertNotContains(sessions, fmt.Sprintf("[U] %s:%d->%s", s.ServerAddr(), s.Ports.Server,
		s.Interfaces.Client.Host.Ip4AddressString()))
}

func HsiProxyLiteUdpIdleDisabledTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp idle-timeout 0"))
	s.StartProxyLiteUdp4("hsi-offload", "fifo-size 4k")

	finished := StartHsiUdpEchoClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		100*time.Millisecond, "hsi-udp-idle-disabled-warm", "hsi-udp-idle-disabled-first",
		"hsi-udp-idle-disabled-second")
	WaitProxyLiteTracked(vpp, func() {})
	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)
	AssertContains(result.Output, "hsi-udp-idle-disabled-second")

	time.Sleep(1500 * time.Millisecond)
	hsi := vpp.Vppctl("show hsi")
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "udp-idle-timeout"))
	AssertEqual(0, HsiCounterValue(hsi, "udp-idle-cleanup-scheduled"))
	AssertContains(hsi, "udp-tracked session")
	AssertNotContains(hsi, "udp-drain session")
}

func runHsiProxyLiteUdpIdleTimeoutTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp idle-timeout 1"))
	s.StartProxyLiteUdp4("hsi-offload", "fifo-size 4k")

	finished := StartHsiUdpEchoClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		100*time.Millisecond, "hsi-udp-idle-warm", "hsi-udp-idle-first", "hsi-udp-idle-second")
	WaitProxyLiteTracked(vpp, func() {})
	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)
	AssertContains(result.Output, "hsi-udp-idle-second")

	hsi := WaitHsiCounterAtLeast(vpp, "udp-idle-timeout", 1)
	Log(hsi)
	hsi = WaitHsiCounterAtLeast(vpp, "udp-cleanup-completed", 2)
	Log(hsi)
	AssertEqual(1, HsiCounterValue(hsi, "udp-idle-cleanup-scheduled"))
	AssertNotContains(hsi, "udp-tracked session")
	AssertProxyLiteHsiCleanups(vpp, 2)
}

func HsiProxyLiteUdpIdleTimeoutTest(s *HsiSuite) {
	runHsiProxyLiteUdpIdleTimeoutTest(s)
}

func HsiProxyLiteUdpIpv6IdleTimeoutTest(s *HsiSuite) {
	remoteServerConn := StartUdpEchoServer(s.ServerAddr6(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp idle-timeout 1"))
	s.StartProxyLiteUdp6("hsi-offload", "fifo-size 4k")

	finished := StartHsiUdpEchoClient(s.ServerAddr6(), s.Ports.Server, s.NetNamespaces.Client,
		100*time.Millisecond, "hsi-udp-ipv6-idle-warm", "hsi-udp-ipv6-idle-first",
		"hsi-udp-ipv6-idle-second")
	WaitProxyLiteTracked(vpp, func() {})
	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)
	AssertContains(result.Output, "hsi-udp-ipv6-idle-second")

	hsi := WaitHsiCounterAtLeast(vpp, "udp-idle-timeout", 1)
	Log(hsi)
	hsi = AssertHsiUdpCleaned(vpp, 2)
	Log(hsi)
	AssertEqual(1, HsiCounterValue(hsi, "udp-idle-cleanup-scheduled"))
}

func HsiProxyLiteUdpIdleTimeoutMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runHsiProxyLiteUdpIdleTimeoutTest(s)
}

func runHsiProxyLiteUdpRepeatedMigrationIdleMWTest(s *HsiSuite, flows int) {
	setupHsiUdpMigrationTest(s)

	remoteServerConn := StartUdpEchoServer(s.ServerAddr(), int(s.Ports.Server))
	defer remoteServerConn.Close()

	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi udp idle-timeout 1"))
	s.StartProxyLiteUdp4("hsi-offload", "fifo-size 4k")

	// Keep each source port in use while HSI can still match its UDP tuple.
	releaseClients := make(chan struct{})
	defer close(releaseClients)
	for i := 0; i < flows; i++ {
		second := fmt.Sprintf("hsi-udp-mw-idle-second-%d", i)
		finished := StartHsiUdpEchoClientWithReservedPort(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
			100*time.Millisecond, releaseClients, fmt.Sprintf("hsi-udp-mw-idle-warm-%d", i),
			fmt.Sprintf("hsi-udp-mw-idle-first-%d", i), second)
		WaitProxyLiteTrackedCount(vpp, i+1, func() {
			// Client result shows if its datagrams were echoed, i.e., reached vpp
			select {
			case result := <-finished:
				Log("flow %d client err %v output:\n%s", i, result.Err, result.Output)
			case <-time.After(15 * time.Second):
				Log("flow %d client did not finish", i)
			}
		})
		result := <-finished
		Log(result.Output)
		AssertNil(result.Err, result.Output)
		AssertContains(result.Output, second)
	}

	hsi := WaitHsiCounterAtLeast(vpp, "udp-cleanup-completed", flows*2)
	Log(hsi)
	AssertGreaterThan(HsiCounterValue(hsi, "udp-track-migrated"), 0)
	AssertNotContains(hsi, "udp-tracked session")
	AssertNotContains(hsi, "udp-drain session")
	// Migrated flows must be reported once, on the migrated session
	AssertProxyLiteHsiCleanups(vpp, flows*2)
}

func HsiProxyLiteUdpRepeatedMigrationIdleMWTest(s *HsiSuite) {
	runHsiProxyLiteUdpRepeatedMigrationIdleMWTest(s, 8)
}

// Client data in flight when the drain closes the window must still be cached.
// Rate limit the client so its packets are still queued while the drain waits
// for the slow target, with fifos large enough to not close the window before
// track. That overflows the one packet cache.
func HsiProxyLiteDrainCacheOverflowTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance

	Log(vpp.Vppctl("set nsim poll-main-thread delay 100 ms bandwidth 40 gbit"))
	Log(vpp.Vppctl("nsim output-feature enable-disable " + s.Interfaces.Server.VppName()))
	clearNetem := s.AddClientNetem("rate", "2mbit")
	defer clearNetem()

	Log(vpp.Vppctl("hsi tcp drain-cache max-packets 1"))
	s.StartProxyLiteTcp4("hsi-offload", "fifo-size 4m")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-overflow", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 10,
		"-T", uploadFileName, "-H", "Expect:")

	WaitProxyLiteTracked(vpp, func() {})
	AssertNotNil(<-finished)
	hsi := WaitHsiContains(vpp, "tcp-drain-cache-overflow 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

func runHsiProxyLiteDrainTimeoutTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi tcp drain-timeout 1"))
	s.StartProxyLiteTcp4("hsi-offload-stall", "fifo-size 4k")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-timeout", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 20,
		"-T", uploadFileName, "-H", "Expect:", "--limit-rate", "64k")

	WaitProxyLiteTracked(vpp, func() {})

	err := <-finished
	AssertNotNil(err)
	AssertContains(err.Error(), "Connection reset by peer")
	hsi := WaitHsiCounterAtLeast(vpp, "tcp-drain-stalled", 1)
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
	// Drain failure aborts the pair, both sessions must still be reported
	AssertProxyLiteHsiCleanups(vpp, 2)
}

func HsiProxyLiteDrainTimeoutTest(s *HsiSuite) {
	runHsiProxyLiteDrainTimeoutTest(s)
}

// Target never acks drained data, so tcp gives up retransmitting before the hsi
// drain timeout. Hsi must abort the pair and the session layer must clean up the
// session, and notify proxy-lite, once tcp deletes the connection. Takes ~100s
// because tcp gives up only after TCP_RTO_BOFF_MAX backoffs.
// Client gives up while the proxy-lite connect to the target is pending and a
// new client connects before that connect completes. The pending connect must
// not pick up the new client's proxy-lite session, and with it its fifos.
func HsiProxyLiteClientCloseWhileConnectingTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/64B", s.ServerAddr(), s.Ports.Server)
	AssertNotNil(<-startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 1))
	// Connect is still pending, only the client session goes away
	WaitProxyLiteSessionGoneWithin(s, 10*time.Second, false)

	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 20)
	WaitProxyLiteCounterAtLeast(vpp, "accepted", 2)
	unblock()
	AssertNil(<-finished)

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "hsi tracked 1")
	AssertProxyLiteSessionsCleaned(s)
}

// Without hsi offload, proxy-lite proxies the pair. With the pair's sessions on
// different workers and the client closing first, the target session, which
// uses fifos the client session allocated, is cleaned up last
func HsiProxyLiteNoOffloadMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4()

	uri := fmt.Sprintf("http://%s:%d/64B", s.ServerAddr(), s.Ports.Server)
	AssertNil(<-startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 20))

	output := vpp.Vppctl("show proxy-lite")
	Log(output)
	AssertContains(output, "proxied 1")
	// Target session waits out time-wait before cleanup
	WaitProxyLiteSessionGoneWithin(s, 20*time.Second, true)
	AssertProxyLiteSessionsCleanedCount(s, 0)
}

func HsiProxyLiteDrainTransportClosedTest(s *HsiSuite) {
	runHsiProxyLiteDrainTransportClosedTest(s)
}

// Use a 1 ms TCP cleanup to exercise deletion before HSI's drain scan. The
// deleted transport must still result in both session cleanup notifications.
func HsiProxyLiteDrainTransportDeletedTest(s *HsiSuite) {
	runHsiProxyLiteDrainTransportClosedTest(s)
}

// Proxy target session, on another worker than the client session in MW
// tests, is torn down while the pair is draining
func HsiProxyLiteDrainTransportClosedMWTest(s *HsiSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runHsiProxyLiteDrainTransportClosedTest(s)
}

func runHsiProxyLiteDrainTransportClosedTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi tcp drain-timeout 300"))
	// Tcp resets the connection after one retransmit, not after 8, about 100s
	Log(vpp.Vppctl("set tcp max-rto-backoffs 1"))
	dropData := s.DropServerDataSegments()
	defer dropData()
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload", "fifo-size 4k")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-transport-closed", s.ServerAddr(),
		s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 20,
		"-T", uploadFileName, "-H", "Expect:", "--limit-rate", "256k")

	// First drained segment must be full size so it is dropped and never acked
	WaitProxyLitePendingRxAtLeast(vpp, 2048)
	unblock()
	WaitProxyLiteTracked(vpp, func() {})
	// Keep target timeouts, e.g., nginx client body timeout, from closing the pair
	reblock := s.BlockServerReplies()
	defer reblock()

	hsi := WaitHsiCounterAtLeastWithin(vpp, "tcp-drain-transport-closed", 1, 20*time.Second)
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-drain-stalled"))
	AssertNotNil(<-finished)
	AssertProxyLiteSessionsCleaned(s)
	AssertProxyLiteHsiCleanups(vpp, 2)
}

// A drain recovers losses by rto, as hsi consumes the acks. The drained data is
// dropped until rtos mark it lost, then the retransmits get through. More is
// queued than one flight, so tcp keeps sending as hsi's acks arrive, and its loss
// state must follow them. The drain completes
func HsiProxyLiteDrainRtoTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi tcp drain-timeout 30"))
	dropData := s.DropServerDataSegments()
	defer dropData()
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-drain-rto", s.ServerAddr(),
		s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 60,
		"-T", uploadFileName, "-H", "Expect:")

	WaitProxyLitePendingRxAtLeast(vpp, 32<<10)
	unblock()
	WaitProxyLiteTracked(vpp, func() {})
	// The first rto can be 3s, after a syn retransmit while replies were blocked
	stats := ""
	for i := 0; i < 150 && !strings.Contains(stats, "timer retransmit events"); i++ {
		time.Sleep(100 * time.Millisecond)
		stats = vpp.Vppctl("show tcp stats")
	}
	Log(stats)
	AssertContains(stats, "timer retransmit events")
	dropData()

	AssertNil(<-finished)
	hsi := WaitHsiCounterAtLeast(vpp, "tcp-drain-completed", 2)
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-drain-stalled"))
	AssertProxyLiteSessionsCleaned(s)
}

// Tracked flows must survive loss in both directions, i.e., out of order
// segments, retransmits of data already seen and lost acks
func HsiProxyLiteLossTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	clearLoss := s.AddHostLoss(1)
	defer clearLoss()
	s.StartProxyLiteTcp4("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200", 60)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)
	clearLoss()

	hsi := WaitHsiContains(vpp, "tcp-fin-cleanup 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

// Drain with default fifos and no rate limit, so acks and data keep arriving
// while hsi drains. They must not overflow the drain cache.
func HsiProxyLiteDrainActiveSenderTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload")

	uploadFileName := MakeProxyLiteUploadFile()
	defer os.Remove(uploadFileName)

	uri := fmt.Sprintf("http://%s:%d/upload/hsi-proxy-lite-active", s.ServerAddr(),
		s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "201", 60,
		"-T", uploadFileName, "-H", "Expect:")

	WaitProxyLitePendingRxAtLeast(vpp, 32<<10)
	unblock()
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)

	hsi := WaitHsiCounterAtLeast(vpp, "tcp-drain-completed", 2)
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-drain-cache-overflow"))
	AssertProxyLiteSessionsCleaned(s)
}

func runHsiProxyLiteClientAbortTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200", 2,
		"--limit-rate", "1k")
	WaitProxyLiteTracked(vpp, func() {})

	AssertNotNil(<-finished)
	hsi := WaitHsiContains(vpp, "tcp-rst-cleanup 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

func HsiProxyLiteClientAbortTest(s *HsiSuite) {
	runHsiProxyLiteClientAbortTest(s)
}

func HsiTrackerTcpFinTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/64B", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200 OK", 20)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)

	hsi := WaitHsiContains(vpp, "tcp-fin-cleanup 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

func HsiTrackerTcpHalfCloseTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	readyPath, signalPath := HsiTempSignalPaths()
	defer os.Remove(readyPath)
	defer os.Remove(signalPath)

	finished := StartHsiTcpHalfCloseClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		readyPath, signalPath)
	WaitForFile(readyPath, 5*time.Second)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(os.WriteFile(signalPath, []byte("go"), 0644))

	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)

	hsi := WaitHsiContains(vpp, "tcp-fin-cleanup 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

// Pairs that stay half-closed, because the server never closes, are cleaned
// up, and the app notified, once the half-close timeout passes.
func HsiTrackerTcpHalfCloseTimeoutTest(s *HsiSuite) {
	reply := "hsi-half-open-reply"
	closeServer := StartHsiTcpHalfOpenServer(s.ServerAddr(), s.Ports.Server, reply)
	defer closeServer()

	vpp := s.Containers.Vpp.VppInstance
	// Half-closed pairs are checked every fin-wait timeout
	Log(vpp.Vppctl("hsi tcp fin-wait-timeout 0.25 tcp half-close-timeout 0.5"))
	s.StartProxyLiteTcp4("hsi-offload")

	readyPath, signalPath := HsiTempSignalPaths()
	defer os.Remove(readyPath)
	defer os.Remove(signalPath)
	release := make(chan struct{})
	defer close(release)

	finished := StartHsiTcpHalfOpenClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		readyPath, signalPath, reply, release)
	WaitForFile(readyPath, 5*time.Second)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(os.WriteFile(signalPath, []byte("go"), 0644))

	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)

	hsi := WaitHsiCounterAtLeast(vpp, "tcp-half-close-cleanup", 1)
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-rst-cleanup"))
	AssertProxyLiteSessionsCleaned(s)
	AssertProxyLiteHsiCleanups(vpp, 2)
}

// Tracks a proxy-lite tcp pair, with hsi's default tcp idle timeout set to
// hsiTimeout, that exchanges data once more after it's tracked and then stays
// open and idle until release. Options are passed to proxy-lite. Returns when
// the pair's last packet was forwarded, at the latest.
func startHsiTrackerTcpIdle(s *HsiSuite, hsiTimeout string, release <-chan struct{},
	options ...string) time.Time {
	vpp := s.Containers.Vpp.VppInstance
	Log(vpp.Vppctl("hsi tcp idle-timeout " + hsiTimeout))
	s.StartProxyLiteTcp4(append([]string{"hsi-offload"}, options...)...)
	want := "tcp idle-timeout " + hsiTimeout
	if hsiTimeout == "~0" {
		want = "tcp idle-timeout never"
	}
	AssertContains(vpp.Vppctl("show hsi"), want)

	readyPath, signalPath := HsiTempSignalPaths()
	defer os.Remove(readyPath)
	defer os.Remove(signalPath)
	finished := StartHsiTcpIdleClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		readyPath, signalPath, release)
	WaitForFile(readyPath, 5*time.Second)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(os.WriteFile(signalPath, []byte("go"), 0644))
	AssertNil((<-finished).Err)
	return time.Now()
}

// Checks that the idle pair, with an idle timeout of 1 second, is cleaned up,
// and the app notified, although neither side closes. Cleanup is a timeout
// after the last packet and at most 2 wheel ticks later, see HSI_WHEEL_TICK.
func runHsiTrackerTcpIdleCleanupTest(s *HsiSuite, hsiTimeout string, options ...string) {
	closeServer := StartHsiTcpHalfOpenServer(s.ServerAddr(), s.Ports.Server, "")
	defer closeServer()
	release := make(chan struct{})
	defer close(release)
	last := startHsiTrackerTcpIdle(s, hsiTimeout, release, options...)

	vpp := s.Containers.Vpp.VppInstance
	time.Sleep(time.Until(last.Add(500 * time.Millisecond)))
	AssertEqual(0, HsiCounterValue(vpp.Vppctl("show hsi"), "tcp-idle-cleanup"))
	hsi := WaitHsiCounterAtLeastWithin(vpp, "tcp-idle-cleanup", 1,
		time.Until(last.Add(4*time.Second)))
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-fin-cleanup"))
	AssertEqual(0, HsiCounterValue(hsi, "tcp-rst-cleanup"))
	AssertProxyLiteSessionsCleaned(s)
	AssertProxyLiteHsiCleanups(vpp, 2)
}

// Pairs tracked without their own idle timeout use hsi's default.
func HsiTrackerTcpIdleTimeoutTest(s *HsiSuite) {
	runHsiTrackerTcpIdleCleanupTest(s, "1")
}

// A pair's own idle timeout applies although hsi's default keeps idle pairs.
func HsiTrackerTcpIdleTrackArgTest(s *HsiSuite) {
	runHsiTrackerTcpIdleCleanupTest(s, "~0", "hsi-idle-timeout 1")
}

// Pairs tracked with an idle timeout of ~0 are kept, although hsi's default
// would clean them up.
func HsiTrackerTcpIdleDisabledTest(s *HsiSuite) {
	closeServer := StartHsiTcpHalfOpenServer(s.ServerAddr(), s.Ports.Server, "")
	defer closeServer()
	release := make(chan struct{})
	defer close(release)
	last := startHsiTrackerTcpIdle(s, "1", release, "hsi-idle-timeout ~0")

	// Past when the default would clean it up
	time.Sleep(time.Until(last.Add(3500 * time.Millisecond)))
	hsi := s.Containers.Vpp.VppInstance.Vppctl("show hsi")
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-idle-cleanup"))
	AssertContains(hsi, "tcp-tracked session")
}

func HsiTrackerTcpInvalidRstTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	readyPath, signalPath := HsiTempSignalPaths()
	defer os.Remove(readyPath)
	defer os.Remove(signalPath)

	finished := StartHsiTcpInvalidRstClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		readyPath, signalPath)
	WaitForFile(readyPath, 5*time.Second)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(os.WriteFile(signalPath, []byte("go"), 0644))

	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)

	hsi := WaitHsiContains(vpp, "tcp-fin-cleanup 1")
	Log(hsi)
	AssertEqual(0, HsiCounterValue(hsi, "tcp-rst-cleanup"))
	AssertProxyLiteSessionsCleaned(s)
}

// Resets below the highest seq seen must tear down drained pairs. The drain
// closed the window, so commit must restore it for reset validation.
func HsiTrackerTcpDrainedRstTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	unblock := s.BlockServerReplies()
	defer unblock()
	s.StartProxyLiteTcp4("hsi-offload")

	readyPath, signalPath := HsiTempSignalPaths()
	defer os.Remove(readyPath)
	defer os.Remove(signalPath)

	finished := StartHsiTcpOldSeqRstClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		s.Interfaces.Client.Host.Name(), readyPath, signalPath)
	WaitForFile(readyPath, 5*time.Second)
	WaitProxyLitePendingRx(vpp)
	unblock()
	WaitProxyLiteTracked(vpp, func() {})
	Log(WaitHsiCounterAtLeast(vpp, "tcp-drain-completed", 2))
	AssertNil(os.WriteFile(signalPath, []byte("go"), 0644))

	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)

	hsi := WaitHsiCounterAtLeast(vpp, "tcp-rst-cleanup", 1)
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

func runHsiTrackerTcpFinReplayTest(s *HsiSuite, replayDelay time.Duration) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	s.StartProxyLiteTcp4("hsi-offload")

	readyPath, signalPath := HsiTempSignalPaths()
	defer os.Remove(readyPath)
	defer os.Remove(signalPath)

	finished := StartHsiTcpFinReplayClient(s.ServerAddr(), s.Ports.Server, s.NetNamespaces.Client,
		s.Interfaces.Client.Host.Name(), readyPath, signalPath, replayDelay, 1)
	WaitForFile(readyPath, 5*time.Second)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(os.WriteFile(signalPath, []byte("go"), 0644))

	result := <-finished
	Log(result.Output)
	AssertNil(result.Err, result.Output)

	hsi := WaitHsiContains(vpp, "tcp-fin-cleanup 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}

func HsiTrackerTcpFinDuplicateTest(s *HsiSuite) {
	runHsiTrackerTcpFinReplayTest(s, 0)
}

func HsiTrackerTcpFinRetransmitTest(s *HsiSuite) {
	runHsiTrackerTcpFinReplayTest(s, 500*time.Millisecond)
}

func HsiTrackerTcpOptionRewriteTest(s *HsiSuite) {
	s.SetupNginxServer()
	vpp := s.Containers.Vpp.VppInstance
	vpp.EnablePcapTrace()
	s.StartProxyLiteTcp4("hsi-offload")

	uri := fmt.Sprintf("http://%s:%d/64B", s.ServerAddr(), s.Ports.Server)
	finished := startCurlHttpRequest(uri, s.NetNamespaces.Client, "200", 20)
	WaitProxyLiteTracked(vpp, func() {})
	AssertNil(<-finished)
	vpp.CollectPcapTrace()

	packets, err := tcpharness.ReadPcapIPv4TCPPackets(vpp.PcapTracePath())
	AssertNil(err)
	hasTSOpt := false
	for _, packet := range packets {
		if packet.HasTSOpt && (packet.SrcPort == s.Ports.Server || packet.DstPort == s.Ports.Server) {
			hasTSOpt = true
			break
		}
	}
	AssertEqual(true, hasTSOpt, "expected tracked flow to preserve TCP timestamp options")

	hsi := WaitHsiContains(vpp, "tcp-fin-cleanup 1")
	Log(hsi)
	AssertProxyLiteSessionsCleaned(s)
}
