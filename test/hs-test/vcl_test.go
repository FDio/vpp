package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/ginkgo/v2"
)

func init() {
	RegisterVclSuite("VclSuiteVperf", VclVperfTcpTest, VclVperfUdpTest, VclHttpPostTest)
	RegisterVclSuite("VclSuiteQuic", VclQuicUnidirectionalStreamTest, VclQuicBidirectionalStreamTest,
		VclQuicUnidirectionalStreamClientResetTest, VclQuicUnidirectionalStreamServerResetTest,
		VclQuicBidirectionalStreamClientResetTest, VclQuicBidirectionalStreamServerResetTest,
		VclQuicClientCloseConnectionTest, VclQuicServerCloseConnectionTest)
	RegisterVclSuite("VclSuiteMisc", XVperfVclClientUdpTest, XVperfVclClientTcpTest, XVperfVclServerUdpTest,
		XVperfVclServerTcpTest, VclClUdpDscpTest, VclDtlsOverMTUTest, VclRetryAttachTest,
		VclEpollLtSlowReaderTest, VclEpollAddClosedSessionTest, VclSelectFailedConnectTest)
	RegisterVclMWTests(VclQuicUnidirectionalStreamsMWTest)
}

func vclGetLabelValue(output, label string) (int, error) {
	lines := strings.SplitSeq(output, "\n")
	for line := range lines {
		if strings.Contains(line, label) {
			return strconv.Atoi(strings.Fields(strings.SplitAfter(line, ":")[1])[0])
		}
	}
	return 0, fmt.Errorf("label '%s' not found", label)
}

func getVclConfig(c *Container, ns_id_optional ...string) string {
	var s Stanza
	ns_id := "default"
	if len(ns_id_optional) > 0 {
		ns_id = ns_id_optional[0]
	}
	s.NewStanza("vcl").
		Append(fmt.Sprintf("app-socket-api %[1]s/var/run/app_ns_sockets/%[2]s", c.GetContainerWorkDir(), ns_id)).
		Append("app-scope-global").
		Append("app-scope-local").
		Append("use-mq-eventfd")
	if len(ns_id_optional) > 0 {
		s.Append(fmt.Sprintf("namespace-id %[1]s", ns_id)).
			Append(fmt.Sprintf("namespace-secret %[1]s", ns_id))
	}
	return s.Close().ToString()
}

func XVperfVclClientUdpTest(s *VclSuite) {
	testXVperfVclClient(s, "udp")
}

func XVperfVclClientTcpTest(s *VclSuite) {
	testXVperfVclClient(s, "tcp")
}

func testXVperfVclClient(s *VclSuite, proto string) {
	s.SetupAppContainers()

	serverVpp := s.Containers.ServerVpp.VppInstance

	serverVpp.Vppctl("vperf server uri %s://%s/%s fifo-size 64k", proto, s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	vperfClnContainer := s.GetTransientContainerByName("client-app")
	vperfClnContainer.CreateFile("/vcl.conf", getVclConfig(vperfClnContainer))

	testClientCommand := fmt.Sprintf("vperf_client -N 100 -p %s %s %s 2>&1 | tee %s",
		proto, s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1, VclTestClnLogFileName(vperfClnContainer))
	Log(testClientCommand)
	vperfClnContainer.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	o, err := vperfClnContainer.Exec(true, WrapCmdWithLineBuffering(testClientCommand))
	AssertNil(err)
	AssertNotContains(o, "aborting test")
	Log(o)
	AssertContains(o, "CLIENT RESULTS")
}

func XVperfVclServerUdpTest(s *VclSuite) {
	testXVperfVclServer(s, "udp")
}

func XVperfVclServerTcpTest(s *VclSuite) {
	testXVperfVclServer(s, "tcp")
}

func testXVperfVclServer(s *VclSuite, proto string) {
	s.SetupAppContainers()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer cancel()
	srvVppCont := s.Containers.ServerVpp
	srvAppCont := s.Containers.ServerApp
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	srvAppCont.CreateFile("/vcl.conf", getVclConfig(srvVppCont))
	srvAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	vclSrvCmd := fmt.Sprintf("vperf_server -p %s -B %s %s", proto, serverVethAddress, s.Ports.Port1)
	wg.Go(func() {
		defer GinkgoRecover()
		o, oErr, err := srvAppCont.ExecLineBuffered(ctx, true, vclSrvCmd)
		Log(o)
		Log(oErr)
		AssertNil(err, o+oErr)
	})

	srvVppCont.VppInstance.WaitForApp("vperf_srv_vcl", 3)
	clientVpp := s.Containers.ClientVpp.VppInstance
	testBytes := ""
	if proto == "udp" {
		// Suppress the VCL server's one-byte migration probe; it can race
		// the builtin client's teardown.
		testBytes = " test-bytes"
	}
	o := clientVpp.Vppctl("vperf client uri %s://%s/%s fifo-size 64k verbose bytes 2m%s",
		proto, serverVethAddress, s.Ports.Port1, testBytes)
	cancel()
	wg.Wait()
	Log(o)
	AssertContains(o, "Test finished at")
}

func testVclVperf(s *VclSuite, proto string, extraArgs ...string) (string, string) {
	s.SetupAppContainers()

	extras := ""
	if len(extraArgs) > 0 {
		extras = strings.Join(extraArgs, " ")
		extras += " "
	}
	srvVppCont := s.Containers.ServerVpp
	srvAppCont := s.Containers.ServerApp
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	srvAppCont.CreateFile("/vcl.conf", getVclConfig(srvVppCont))
	srvAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	vclSrvCmd := fmt.Sprintf("vperf_server -p %s -B %s %s > %s 2>&1",
		proto, serverVethAddress, s.Ports.Port1, VclTestSrvLogFileName(srvAppCont))

	srvAppCont.ExecServer(true, WrapCmdWithLineBuffering(vclSrvCmd))
	srvVppCont.VppInstance.WaitForApp("vperf_srv_vcl", 3)

	if proto == "quic" {
		o := s.Containers.ServerVpp.VppInstance.Vppctl("show quic crypto context")
		Log(o)
		AssertNotEmpty(o)
		AssertContains(o, "n_sub: 1")
	}
	vperfClnContainer := s.GetTransientContainerByName("client-app")
	vperfClnContainer.CreateFile("/vcl.conf", getVclConfig(vperfClnContainer))

	testClientCommand := fmt.Sprintf("vperf_client -X -S %s-p %s %s %s 2>&1 | tee %s",
		extras, proto, serverVethAddress, s.Ports.Port1, VclTestClnLogFileName(vperfClnContainer))
	vperfClnContainer.AddEnvVar("VCL_CONFIG", "/vcl.conf")

	o, err := vperfClnContainer.Exec(true, WrapCmdWithLineBuffering(testClientCommand))
	Log("****** Client output:\n%s\n******", o)

	oSrv, errSrv := srvAppCont.Exec(false, "cat %s", VclTestSrvLogFileName(srvAppCont))
	Log("****** Server output:\n%s\n******", oSrv)

	AssertNil(err, o)
	AssertNotContains(o, "aborting test")
	AssertNil(errSrv, oSrv)
	return o, oSrv
}

func VclVperfTcpTest(s *VclSuite) {
	testVclVperf(s, "tcp")
}

func VclVperfUdpTest(s *VclSuite) {
	testVclVperf(s, "udp")
}

func VclQuicUnidirectionalStreamTest(s *VclSuite) {
	_, oSrv := testVclVperf(s, "quic", "-N 1000")
	AssertNotContains(oSrv, "ERROR: expected unidirectional stream")
	minBytes, err := vclGetLabelValue(oSrv, "client tx bytes")
	AssertNil(err)
	serverRxBytes, err := vclGetLabelValue(oSrv, "rx bytes")
	AssertNil(err)
	AssertGreaterEqual(serverRxBytes, minBytes, "server receive less data")
}

func VclQuicUnidirectionalStreamsMWTest(s *VclSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	_, oSrv := testVclVperf(s, "quic", "-s 80 -q 10 -N 1000")
	AssertNotContains(oSrv, "ERROR: expected unidirectional stream")
	o := s.Containers.ClientVpp.VppInstance.Vppctl("show quic crypto context")
	AssertEmpty(o)
	o = s.Containers.ServerVpp.VppInstance.Vppctl("show quic crypto context")
	AssertEmpty(o)
}

func VclQuicBidirectionalStreamTest(s *VclSuite) {
	_, oSrv := testVclVperf(s, "quic", "-B -N 1000")
	minBytes, err := vclGetLabelValue(oSrv, "client tx bytes")
	AssertNil(err)
	serverRxBytes, err := vclGetLabelValue(oSrv, "rx bytes")
	AssertNil(err)
	serverTxBytes, err := vclGetLabelValue(oSrv, "tx bytes")
	AssertNil(err)
	AssertGreaterEqual(serverRxBytes, minBytes, "server receive less data")
	AssertGreaterEqual(serverTxBytes, minBytes, "server send less data")
}

func VclQuicUnidirectionalStreamClientResetTest(s *VclSuite) {
	oCln, oSrv := testVclVperf(s, "quic", "-N 1000 -t client-rst-stream")
	AssertNotContains(oSrv, "ctrl session went away")
	AssertNotContains(oSrv, "invalid application error code")
	serverRstCount, err := vclGetLabelValue(oSrv, "reset count")
	AssertNil(err)
	AssertEqual(serverRstCount, 1, "server stream should receive reset")
	clientRstCount, err := vclGetLabelValue(oCln, "reset count")
	AssertNil(err)
	AssertEqual(clientRstCount, 0, "client stream should not receive reset")
}

func VclQuicUnidirectionalStreamServerResetTest(s *VclSuite) {
	oCln, oSrv := testVclVperf(s, "quic", "-N 1000 -t server-rst-stream")
	AssertNotContains(oSrv, "ctrl session went away")
	AssertNotContains(oCln, "invalid application error code")
	serverRstCount, err := vclGetLabelValue(oSrv, "reset count")
	AssertNil(err)
	AssertEqual(serverRstCount, 0, "server stream should not receive reset")
	clientRstCount, err := vclGetLabelValue(oCln, "reset count")
	AssertNil(err)
	AssertEqual(clientRstCount, 1, "client stream should receive reset")
}

func VclQuicBidirectionalStreamClientResetTest(s *VclSuite) {
	oCln, oSrv := testVclVperf(s, "quic", "-B -N 1000 -t client-rst-stream")
	AssertNotContains(oSrv, "ctrl session went away")
	AssertNotContains(oSrv, "invalid application error code")
	serverRstCount, err := vclGetLabelValue(oSrv, "reset count")
	AssertNil(err)
	AssertEqual(serverRstCount, 1, "server stream should receive reset")
	clientRstCount, err := vclGetLabelValue(oCln, "reset count")
	AssertNil(err)
	AssertEqual(clientRstCount, 0, "client stream should not receive reset")
}

func VclQuicBidirectionalStreamServerResetTest(s *VclSuite) {
	oCln, oSrv := testVclVperf(s, "quic", "-B -N 1000 -t server-rst-stream")
	AssertNotContains(oSrv, "ctrl session went away")
	AssertNotContains(oCln, "invalid application error code")
	serverRstCount, err := vclGetLabelValue(oSrv, "reset count")
	AssertNil(err)
	AssertEqual(serverRstCount, 0, "server stream should not receive reset")
	clientRstCount, err := vclGetLabelValue(oCln, "reset count")
	AssertNil(err)
	AssertEqual(clientRstCount, 1, "client stream should receive reset")
}

func VclQuicClientCloseConnectionTest(s *VclSuite) {
	oCln, oSrv := testVclVperf(s, "quic", "-B -N 1000 -t client-close-conn")
	AssertNotContains(oSrv, "ctrl session went away")
	AssertNotContains(oSrv, "invalid application error code")
	serverCloseCount, err := vclGetLabelValue(oSrv, "close count")
	AssertNil(err)
	AssertEqual(serverCloseCount, 1, "server connection should be closed by client")
	clientCloseCount, err := vclGetLabelValue(oCln, "close count")
	AssertNil(err)
	AssertEqual(clientCloseCount, 0, "client connection shloud not be closed by server")
}

func VclQuicServerCloseConnectionTest(s *VclSuite) {
	oCln, oSrv := testVclVperf(s, "quic", "-B -N 1000 -t server-close-conn")
	AssertNotContains(oSrv, "ctrl session went away")
	AssertNotContains(oCln, "invalid application error code")
	serverCloseCount, err := vclGetLabelValue(oSrv, "close count")
	AssertNil(err)
	AssertEqual(serverCloseCount, 0, "server connection should not be closed by client")
	clientCloseCount, err := vclGetLabelValue(oCln, "close count")
	AssertNil(err)
	AssertEqual(clientCloseCount, 1, "client connection shloud be closed by server")
}

func VclHttpPostTest(s *VclSuite) {
	testVclVperf(s, "http")
}

func VclDtlsOverMTUTest(s *VclSuite) {
	s.SetupAppContainers()
	srvVppCont := s.Containers.ServerVpp
	srvAppCont := s.Containers.ServerApp
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	srvAppCont.CreateFile("/vcl.conf", getVclConfig(srvVppCont))
	srvAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	vclSrvCmd := fmt.Sprintf("vperf_server -p dtls -B %s %s > %s 2>&1",
		serverVethAddress, s.Ports.Port1, VclTestSrvLogFileName(srvAppCont))
	srvAppCont.ExecServer(true, WrapCmdWithLineBuffering(vclSrvCmd))
	srvVppCont.VppInstance.WaitForApp("vperf_srv_vcl", 3)

	vperfClnContainer := s.GetTransientContainerByName("client-app")
	vperfClnContainer.CreateFile("/vcl.conf", getVclConfig(vperfClnContainer))

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	testClientCommand := fmt.Sprintf("vperf_client -p dtls -N 1 -b 8192 %s %s 2>&1 | tee %s",
		serverVethAddress, s.Ports.Port1, VclTestClnLogFileName(vperfClnContainer))
	vperfClnContainer.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	_, err := vperfClnContainer.ExecContext(ctx, true, WrapCmdWithLineBuffering(testClientCommand))
	AssertNil(err)
}

func VclRetryAttachTest(s *VclSuite) {
	testRetryAttach(s, "tcp")
}

func testRetryAttach(s *VclSuite, proto string) {
	s.SetupAppContainers()

	srvVppContainer := s.GetTransientContainerByName("server-vpp")
	vperfSrvContainer := s.Containers.ServerApp
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	vperfSrvContainer.CreateFile("/vcl.conf", getVclConfig(vperfSrvContainer))
	vperfSrvContainer.AddEnvVar("VCL_CONFIG", "/vcl.conf")

	vclSrvCmd := fmt.Sprintf("vperf_server -p %s -B %s %s > %s 2>&1",
		proto, serverVethAddress, s.Ports.Port1, VclTestSrvLogFileName(vperfSrvContainer))
	vperfSrvContainer.ExecServer(true, WrapCmdWithLineBuffering(vclSrvCmd))
	srvVppContainer.VppInstance.WaitForApp("vperf_srv_vcl", 3)

	Log("This whole test case can take around 3 minutes to run. Please be patient.")
	Log("... Running first vperf client test, before disconnect.")

	vperfClnContainer := s.GetTransientContainerByName("client-app")
	vperfClnContainer.CreateFile("/vcl.conf", getVclConfig(vperfClnContainer))

	// pipefail keeps the client's exit status through tee
	testClientCommand := fmt.Sprintf("stdbuf -oL -eL vperf_client -U -p %s %s %s 2>&1 | tee %s",
		proto, serverVethAddress, s.Ports.Port1, VclTestClnLogFileName(vperfClnContainer))
	vperfClnContainer.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	o, err := vperfClnContainer.Exec(true, "bash -o pipefail -c %q", testClientCommand)
	AssertNil(err)
	AssertNotContains(o, "aborting test")
	Log(o)
	Log("... First test ended. Stopping VPP server now.")

	// Stop server-vpp-instance, start it again and then run vperf_client once more
	srvVppContainer.VppInstance.Disconnect()
	srvVppContainer.VppInstance.Stop()

	s.SetupServerVpp()

	Log("... VPP server is starting again, waiting for the server to listen again.")
	readyCtx, cancelReady := context.WithTimeout(context.Background(), 30*time.Second)
	err = srvVppContainer.VppInstance.WaitForTCPListener(readyCtx,
		serverVethAddress+":"+s.Ports.Port1, "vperf_srv_vcl")
	cancelReady()
	AssertNil(err, fmt.Sprint(err))

	Log("... Running second vperf client test, after disconnect and re-attachment.")
	testClientCommand = fmt.Sprintf("stdbuf -oL -eL vperf_client -U -X -p %s %s %s 2>&1 | tee %s",
		proto, serverVethAddress, s.Ports.Port1, VclTestClnLogFileName(vperfClnContainer))
	o, err = vperfClnContainer.Exec(true, "bash -o pipefail -c %q", testClientCommand)
	Log("****** Client output:\n%s\n******", o)

	oSrv, errSrv := vperfSrvContainer.Exec(false, "cat %s", VclTestSrvLogFileName(vperfSrvContainer))
	Log("****** Server output:\n%s\n******", oSrv)

	AssertNil(err, o)
	AssertNotContains(o, "aborting test")
	AssertNil(errSrv, oSrv)
	Log("Done.")
}

func VclClUdpDscpTest(s *VclSuite) {
	s.SetupAppContainers()

	srvVppCont := s.Containers.ServerVpp
	srvAppCont := s.Containers.ServerApp
	srvAppCont.CreateFile("/vcl.conf", getVclConfig(srvVppCont))
	srvAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	// DSCP 40 - Class selector 5 - Signalling
	vclSrvCmd := fmt.Sprintf("vcl_test_app -s %s -d 40", serverVethAddress)
	srvAppCont.ExecServer(true, vclSrvCmd)
	srvVppCont.VppInstance.WaitForApp("vcl_test_app", 3)

	cliVppCont := s.Containers.ClientVpp
	cliAppCont := s.Containers.ClientApp
	cliAppCont.CreateFile("/vcl.conf", getVclConfig(cliVppCont))
	cliAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	cliVppCont.VppInstance.Vppctl("arping %s %s", serverVethAddress, s.Interfaces.Client.VppName())

	cliVppCont.VppInstance.Vppctl("trace add tap-input 10")
	srvVppCont.VppInstance.Vppctl("trace add tap-input 10")

	// DSCP 16 - Class selector 2 - Network operations
	cliSrvCmd := fmt.Sprintf("vcl_test_app -c %s -d 16", serverVethAddress)
	o, err := cliAppCont.Exec(true, cliSrvCmd)
	AssertNil(err, o)

	o = srvVppCont.VppInstance.Vppctl("show trace")
	AssertContains(o, "dscp CS2")
	o = cliVppCont.VppInstance.Vppctl("show trace")
	AssertContains(o, "dscp CS5")
}

// Server reads in small chunks from a level-triggered epolled session and
// waits with infinite timeouts. Vpp does not notify again until the rx fifo
// is drained, so epoll wait must not block if level-triggered events exist.
func VclEpollLtSlowReaderTest(s *VclSuite) {
	s.SetupAppContainers()

	srvVppCont := s.Containers.ServerVpp
	srvAppCont := s.Containers.ServerApp
	srvAppCont.CreateFile("/vcl.conf", getVclConfig(srvVppCont))
	srvAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	srvAppCont.ExecServer(true, fmt.Sprintf("vcl_test_app -s %s -p tcp", serverVethAddress))
	srvVppCont.VppInstance.WaitForApp("vcl_test_app", 3)

	cliVppCont := s.Containers.ClientVpp
	cliAppCont := s.Containers.ClientApp
	cliAppCont.CreateFile("/vcl.conf", getVclConfig(cliVppCont))
	cliAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	o, err := cliAppCont.ExecContext(ctx, true, fmt.Sprintf("vcl_test_app -c %s -p tcp", serverVethAddress))
	Log(o)
	AssertNil(err, o)
	AssertContains(o, "received ack from server")
}

// The client closes right after connecting. The server adds the closed session to epoll, so vcl
// postpones a disconnect event, and closes it. Vpp's cleanup frees the session before the server's
// next epoll wait, which must skip the event.
func VclEpollAddClosedSessionTest(s *VclSuite) {
	s.SetupAppContainers()

	srvVppCont := s.Containers.ServerVpp
	srvAppCont := s.Containers.ServerApp
	srvAppCont.CreateFile("/vcl.conf", getVclConfig(srvVppCont))
	srvAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	srvLog := srvAppCont.GetContainerWorkDir() + "/vcl_test_server.log"
	srvAppCont.ExecServer(true, WrapCmdWithLineBuffering(
		fmt.Sprintf("vcl_test_app -s %s -p tcp -C > %s 2>&1", serverVethAddress, srvLog)))
	srvVppCont.VppInstance.WaitForApp("vcl_test_app", 3)

	cliVppCont := s.Containers.ClientVpp
	cliAppCont := s.Containers.ClientApp
	cliAppCont.CreateFile("/vcl.conf", getVclConfig(cliVppCont))
	cliAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	o, err := cliAppCont.ExecContext(ctx, true, fmt.Sprintf("vcl_test_app -c %s -p tcp -C", serverVethAddress))
	Log(o)
	AssertNil(err, o)

	var oSrv string
	for range 50 {
		if oSrv, _ = srvAppCont.Exec(false, "cat %s", srvLog); strings.Contains(oSrv, "exiting") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	Log("****** Server output:\n%s\n******", oSrv)
	AssertContains(oSrv, "epoll wait after closed session cleanup returned 0")
}

// The client connects nonblocking to a port nothing listens on, and a blocking connect handles the
// failure, so vcl postpones the event for select. The client closes the failed session, which frees
// it, before it selects. Select must drop the event.
func VclSelectFailedConnectTest(s *VclSuite) {
	s.SetupAppContainers()

	cliVppCont := s.Containers.ClientVpp
	cliAppCont := s.Containers.ClientApp
	cliAppCont.CreateFile("/vcl.conf", getVclConfig(cliVppCont))
	cliAppCont.AddEnvVar("VCL_CONFIG", "/vcl.conf")
	serverVethAddress := s.Interfaces.Server.Ip4AddressString()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	o, err := cliAppCont.ExecContext(ctx, true, fmt.Sprintf("vcl_test_app -c %s -p tcp -F", serverVethAddress))
	Log(o)
	AssertNil(err, o)
	AssertContains(o, "select after closing failed connect returned 0")
}
