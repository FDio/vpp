package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/ginkgo/v2"
)

func init() {
	RegisterNoTopoSuite("NoTopoSuiteCutThru", BuiltinVperfVclClientCutThruTest, RedisCutThruTest,
		LdpIperfTcpCutThruTest, LdpIperfUdpCutThruTest, VclCutThruSegmentsReaderTest,
		VclCutThruEpolloutAfterEagainTest, VclCutThruServerEpolloutAfterEagainTest,
		VclCutThruUdpWaitWritableTest,
		LdpCutThruLateThreadTest, LdpCutThruCloseBlockedTest, VclCutThruEpollAddClosedSessionTest)
	RegisterNoTopoMWTests(RedisCutThruMWTest, LdpIperfTcpCutThruMWTest, LdpIperfUdpCutThruMWTest,
		BuiltinVperfVclClientCutThruMWTest)
	RegisterVppProxySuite("VppProxySuiteCutThru", LdpWgetVppProxyNginxCutThruTest,
		LdpWgetVppProxyNginxCutThruSmallFifoTest)
}

func RedisCutThruTest(s *NoTopoSuite) {
	redisCutThru(s)
}

func BuiltinVperfVclClientCutThruTest(s *NoTopoSuite) {
	builtinVperfVclClientCutThru(s)
}

func BuiltinVperfVclClientCutThruMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.CpusPerContainer = 3
	s.SetupTest()
	builtinVperfVclClientCutThru(s)
}

func createSmallFifoVclConfig(container *Container) {
	var vclConf Stanza
	vclFileName := container.GetHostWorkDir() + "/vcl.conf"
	appSocketApi := fmt.Sprintf("app-socket-api %s/var/run/app_ns_sockets/default",
		container.GetContainerWorkDir())

	err := vclConf.
		NewStanza("vcl").
		Append("rx-fifo-size 16384").
		Append("tx-fifo-size 16384").
		Append("app-scope-local").
		Append("app-scope-global").
		Append("use-mq-eventfd").
		Append(appSocketApi).Close().
		SaveToFile(vclFileName)
	AssertNil(err, fmt.Sprint(err))
}

func removeStaleWorkDirVolumes(container *Container, containerWorkDir string) {
	for name, volume := range container.Volumes {
		if volume.IsDefaultWorkDir || volume.ContainerDir == containerWorkDir {
			delete(container.Volumes, name)
		}
	}
}

func builtinVperfVclClientCutThru(s *NoTopoSuite) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	createSmallFifoVclConfig(s.Containers.Vpp)
	clientApp := s.Containers.ClientApp
	removeStaleWorkDirVolumes(clientApp, s.Containers.Vpp.GetContainerWorkDir())
	clientApp.AddEnvVar("VCL_DEBUG", "0")
	clientApp.AddEnvVar("VCL_CONFIG", s.Containers.Vpp.GetContainerWorkDir()+"/vcl.conf")
	clientApp.AddEnvVar("VCL_APP_SCOPE_LOCAL", "true")
	clientApp.AddEnvVar("VCL_APP_SCOPE_GLOBAL", "true")
	defer delete(clientApp.EnvVars, "VCL_DEBUG")
	defer delete(clientApp.EnvVars, "VCL_CONFIG")
	defer delete(clientApp.EnvVars, "VCL_APP_SCOPE_LOCAL")
	defer delete(clientApp.EnvVars, "VCL_APP_SCOPE_GLOBAL")

	clientApp.Run()

	serverAddress := "0.0.0.0"
	clientAddress := "127.0.0.1"
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl("vperf server local-scope uri tcp://%s/%s fifo-size 16k",
		serverAddress, s.Ports.CutThru)
	Log(o)
	AssertNotContains(o, "failed")

	o = vpp.Vppctl("show session verbose proto ct")
	Log(o)
	AssertContains(o, "[CT:T]")

	cmd := fmt.Sprintf("vperf_client -X -B -p tcp -s 1 -N 4 -T 8192 %s %s",
		clientAddress, s.Ports.CutThru)
	o, stderr, err := clientApp.ExecLineBuffered(ctx, true, cmd)
	Log(o)
	Log(stderr)
	AssertNil(ctx.Err(), o+stderr)
	AssertNil(err, o+stderr)
	AssertContains(o+stderr, "CLIENT RESULTS")
	AssertNotContains(o+stderr, "failed")
}

// The server reads zero-copy, with read and free segments, and only once the
// client waits for EPOLLOUT on a full fifo. Its reads must still notify.
func VclCutThruSegmentsReaderTest(s *NoTopoSuite) {
	o := vclCutThruWaitWritable(s, "-D 500 -Z", "-W", "received 65536 bytes", true)
	AssertContains(o, "received ack from server")
}

// The client asks for EPOLLOUT only after a write would block and stops once writable, over
// several fills. Nothing is written after a request, so vpp must still get it to the server.
func VclCutThruEpolloutAfterEagainTest(s *NoTopoSuite) {
	o := vclCutThruWaitWritable(s, "-D 500", "-E", "received 65536 bytes", false)
	AssertContains(o, "received ack from server")
}

// Same, with the server as the writer
func VclCutThruServerEpolloutAfterEagainTest(s *NoTopoSuite) {
	o := vclCutThruWaitWritable(s, "-R -E", "-R -D 500", "received ack from client", false)
	AssertContains(o, "received 65536 bytes")
}

// Over connected udp, three 4 KB datagrams leave the 16 KB fifo short of a fourth, so the writer
// waits for EPOLLOUT with space left and the fifo never fills. The reader's dequeues must still wake
// it, although the writer asks for space only after its last write
func VclCutThruUdpWaitWritableTest(s *NoTopoSuite) {
	o := vclCutThruWaitWritable(s, "-U -D 500", "-U -W", "received 65536 bytes", false)
	AssertContains(o, "received ack from server")
}

// As VclEpollAddClosedSessionTest, over cut-through, so vpp's cleanup of the closed session also
// deletes the ct segment that holds its fifos before the server's next epoll wait. The server must
// not free the fifos once the segment is gone.
func VclCutThruEpollAddClosedSessionTest(s *NoTopoSuite) {
	vclCutThruWaitWritable(s, "-C", "-C", "epoll wait after closed session cleanup returned 0",
		false)
}

// The writer fills its fifo, then waits for it to be writable, and the reader starts only once
// it waits. Returns the client's output, once the server's contains srvExpect. With snapshots, a
// client that fails also logs what vpp and both apps were doing while it was still running
func vclCutThruWaitWritable(s *NoTopoSuite, srvArgs, clnArgs, srvExpect string,
	snapshots bool) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	createSmallFifoVclConfig(s.Containers.Vpp)
	for _, c := range []*Container{s.Containers.ServerApp, s.Containers.ClientApp} {
		c.AddEnvVar("VCL_CONFIG", s.Containers.Vpp.GetContainerWorkDir()+"/vcl.conf")
		defer delete(c.EnvVars, "VCL_CONFIG")
		c.Run()
	}
	vpp := s.Containers.Vpp.VppInstance

	srvLog := s.Containers.Vpp.GetContainerWorkDir() + "/vcl_test_server.log"
	s.Containers.ServerApp.ExecServer(true, WrapCmdWithLineBuffering(
		fmt.Sprintf("vcl_test_app -s 0.0.0.0 -p tcp %s > %s 2>&1", srvArgs, srvLog)))
	vpp.WaitForApp("vcl_test_app", 3)
	var o string
	for range 10 {
		if o = vpp.Vppctl("show session verbose proto ct"); strings.Contains(o, "[CT:") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	Log(o)
	AssertContains(o, "[CT:")

	clnCmd := "vcl_test_app -c 127.0.0.1 -p tcp " + clnArgs
	var snaps []string
	var err error
	if snapshots {
		// The writer gives up 3 s after it last waits and the server reads 500 ms in, so a
		// stalled transfer still waits at 1.5 and 2.5 s, when a working one is done
		state := func() string { return vclCutThruState(s, ctx) }
		o, snaps, err = s.Containers.ClientApp.ExecSnapshots(ctx, true, clnCmd, state,
			1500*time.Millisecond, 2500*time.Millisecond)
	} else {
		o, err = s.Containers.ClientApp.ExecContext(ctx, true, clnCmd)
	}
	var oSrv string
	for range 20 {
		if oSrv, _ = s.Containers.ServerApp.Exec(false, "cat %s", srvLog); strings.Contains(oSrv, srvExpect) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	Log("****** Client output:\n%s\n****** Server output:\n%s\n******", o, oSrv)
	if err != nil {
		for i, snap := range snaps {
			Log("****** Snapshot %d of %d, while the client was waiting:\n%s******",
				i+1, len(snaps), snap)
		}
	}
	AssertNil(err, o)
	AssertContains(oSrv, srvExpect)
	return o
}

// What vpp and the cut-through apps are doing: vpp's sessions, app queues and nodes, and the
// scheduler state of vpp and of both apps
func vclCutThruState(s *NoTopoSuite, ctx context.Context) string {
	return s.Containers.Vpp.VppInstance.SessionState(ctx) +
		s.Containers.Vpp.ProcSchedState(ctx, "vpp") +
		s.Containers.ServerApp.ProcSchedState(ctx, "vcl_test_app") +
		s.Containers.ClientApp.ProcSchedState(ctx, "vcl_test_app")
}

// The main thread blocks in recv before a second thread first calls ldp, so
// it runs without vls locks, and the second thread creates sessions while it
// waits. Main must still be able to close sessions after.
func LdpCutThruLateThreadTest(s *NoTopoSuite) {
	ldpCutThruMtTest(s, "")
}

// As above, but a second thread blocks writing to main's session. Main must
// not release the writer's session lock, so its close fails the write.
func LdpCutThruCloseBlockedTest(s *NoTopoSuite) {
	o := ldpCutThruMtTest(s, " close-blocked")
	AssertContains(o, "recv returned 1")
}

func ldpCutThruMtTest(s *NoTopoSuite, args string) string {
	s.SkipIfLDPreloadASan()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	s.CreateGenericVclConfig(s.Containers.Vpp)
	app := s.Containers.ClientApp
	app.AddEnvVar("VCL_CONFIG", s.Containers.Vpp.GetContainerWorkDir()+"/vcl.conf")
	app.AddEnvVar("LD_PRELOAD", "/usr/lib/libvcl_ldpreload.so")
	defer delete(app.EnvVars, "VCL_CONFIG")
	defer delete(app.EnvVars, "LD_PRELOAD")
	app.Run()

	o, err := app.ExecContext(ctx, true, "vcl_ldp_mt_test "+s.Ports.CutThru+args)
	Log(o)
	AssertNil(ctx.Err(), o)
	AssertNil(err, o)
	AssertContains(o, "closed sessions")
	return o
}

// redis-benchmark (client) core dumps when --threads > 1
func RedisCutThruMWTest(s *NoTopoSuite) {
	s.Skip("Broken")
	s.CpusPerVppContainer = 3
	s.CpusPerContainer = 3
	s.SetupTest()
	redisCutThru(s)
}

func redisCutThru(s *NoTopoSuite) {
	s.SkipIfLDPreloadASan()
	s.SkipIfArm()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.CreateGenericVclConfig(s.Containers.Vpp)
	// delete env vars so the next test is started without them
	containers := [2]*Container{s.Containers.ServerApp, s.Containers.ClientApp}
	for _, c := range containers {
		c.AddEnvVar("VCL_DEBUG", "0")
		c.AddEnvVar("LDP_DEBUG", "0")
		c.AddEnvVar("VCL_CONFIG", s.Containers.Vpp.GetContainerWorkDir()+"/vcl.conf")
		c.AddEnvVar("LD_PRELOAD", "/usr/lib/libvcl_ldpreload.so")
		c.AddEnvVar("VCL_APP_SCOPE_LOCAL", "true")
		defer delete(c.EnvVars, "VCL_CONFIG")
		defer delete(c.EnvVars, "LD_PRELOAD")
		defer delete(c.EnvVars, "VCL_APP_SCOPE_LOCAL")
	}
	s.Containers.Vpp.AddEnvVar("VCL_APP_SCOPE_LOCAL", "true")

	s.Containers.ServerApp.Run()
	s.Containers.ClientApp.Run()

	serverAddress := s.Interfaces.Tap.Ip4AddressString()
	cmd := fmt.Sprintf("redis-server --daemonize yes --protected-mode no --save \"\" --bind %s --loglevel notice --logfile %s",
		serverAddress, RedisServerLogFileName(s.Containers.ServerApp))
	o, err := s.Containers.ServerApp.Exec(true, cmd)
	AssertNil(err)

	// check for sessions during test run
	go func() {
		defer GinkgoRecover()
		time.Sleep(time.Second * 2)
		o = s.Containers.Vpp.VppInstance.Vppctl("show session verbose proto ct")
		Log(o)
		if !strings.Contains(strings.ToLower(o), "[ct:t]") {
			cancel()
			AssertContains(o, "[CT:T]")
		}
	}()

	cmd = fmt.Sprintf("redis-benchmark -q --threads %d -h %s", 1, serverAddress)
	o, err = s.Containers.ClientApp.ExecContext(ctx, true, cmd)
	Log(o)
	AssertNil(err)
}

func LdpIperfTcpCutThruTest(s *NoTopoSuite) {
	AssertGreaterEqualUnlessASanOrCovBuild(ldPreloadIperfCutThru(s, ""), 100, "Iperf bitrate below threshold")
}

func LdpIperfTcpCutThruMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.CpusPerContainer = 3
	s.SetupTest()
	AssertGreaterEqualUnlessASanOrCovBuild(ldPreloadIperfCutThru(s, ""), 100, "Iperf bitrate below threshold")
}

// hangs
func LdpIperfUdpCutThruTest(s *NoTopoSuite) {
	s.Skip("Broken")
	AssertGreaterEqualUnlessASanOrCovBuild(ldPreloadIperfCutThru(s, "-u -b 10g"), 100, "Iperf bitrate below threshold")
}

// hangs
func LdpIperfUdpCutThruMWTest(s *NoTopoSuite) {
	s.Skip("Broken")
	s.CpusPerVppContainer = 3
	s.SetupTest()
	AssertGreaterEqualUnlessASanOrCovBuild(ldPreloadIperfCutThru(s, "-u -b 10g"), 100, "Iperf bitrate below threshold")
}

func LdpWgetVppProxyNginxCutThruTest(s *VppProxySuite) {
	ldpWgetVppProxyNginxCutThru(s, "64k", 64<<10, "--limit-rate=5m --timeout=30", "HTTP/1.1 200 OK")
}

func LdpWgetVppProxyNginxCutThruSmallFifoTest(s *VppProxySuite) {
	ldpWgetVppProxyNginxCutThru(s, "4k", 4096,
		"--header=Range:bytes=0-2097151 --limit-rate=128k --timeout=45",
		"HTTP/1.1 206 Partial Content")
}

func ldpWgetVppProxyNginxCutThru(s *VppProxySuite, proxyFifoSize string, vclFifoSize int, wgetArgs, expectedStatus string) {
	s.SkipIfLDPreloadASan()
	s.SetupNginxServer()
	cleanup := configureVppProxyLdpClient(s, vclFifoSize)
	defer cleanup()

	vppProxy := s.Containers.VppProxy.VppInstance
	cmd := fmt.Sprintf("test proxy server fifo-size %s server-uri tcp://%s:%d client-uri tcp://%s:%d",
		proxyFifoSize, s.VppProxyAddr(), s.Ports.Proxy, s.ServerAddr(), s.Ports.Server)
	output := vppProxy.Vppctl(cmd)
	Log("proxy configured: " + output)
	AssertNotContains(output, "failed")

	ctCheck := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		var sessions string
		for time.Now().Before(deadline) {
			sessions = vppProxy.Vppctl("show session verbose proto ct")
			if strings.Contains(strings.ToLower(sessions), "[ct:t]") {
				Log(sessions)
				ctCheck <- nil
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		Log(sessions)
		ctCheck <- fmt.Errorf("[CT:T] not found in sessions:\n%s", sessions)
	}()

	uri := fmt.Sprintf("http://%s:%d/httpTestFile", s.VppProxyAddr(), s.Ports.Proxy)
	args := fmt.Sprintf("--server-response --progress=dot:giga --tries=1 --no-proxy -O /tmp/ldpProxyHttpTestFile %s %s", wgetArgs, uri)
	log := RunLdpWgetContainer(s.Containers.IperfC, args)
	AssertNil(<-ctCheck)
	AssertContains(log, expectedStatus)
	AssertContains(log, "saved")
	AssertNotContains(log, "bytes remaining to read")
	AssertNotContains(log, "timed out")
}

func configureVppProxyLdpClient(s *VppProxySuite, fifoSize int) func() {
	vppProxy := s.Containers.VppProxy
	client := s.Containers.IperfC
	appSocketApi := fmt.Sprintf("app-socket-api %s/var/run/app_ns_sockets/default",
		vppProxy.GetContainerWorkDir())

	var vclConf Stanza
	err := vclConf.
		NewStanza("vcl").
		Append(fmt.Sprintf("rx-fifo-size %d", fifoSize)).
		Append(fmt.Sprintf("tx-fifo-size %d", fifoSize)).
		Append("app-scope-local").
		Append("app-scope-global").
		Append("use-mq-eventfd").
		Append(appSocketApi).Close().
		SaveToFile(vppProxy.GetHostWorkDir() + "/vcl.conf")
	AssertNil(err, fmt.Sprint(err))

	envVars := map[string]string{
		"VCL_DEBUG":  "0",
		"LDP_DEBUG":  "0",
		"VCL_CONFIG": vppProxy.GetContainerWorkDir() + "/vcl.conf",
		"LD_PRELOAD": "/usr/lib/libvcl_ldpreload.so",
	}
	for key, value := range envVars {
		client.AddEnvVar(key, value)
	}
	return func() {
		for key := range envVars {
			delete(client.EnvVars, key)
		}
	}
}

func RunLdpWgetContainer(clientCont *Container, args string) string {
	cmd := fmt.Sprintf("wget %s", args)
	Log(cmd)
	clientCont.Run()
	output, err := clientCont.Exec(true, cmd)
	Log(output)
	AssertNil(err, output)
	return output
}

// only runs iperf for 5s
func ldPreloadIperfCutThru(s *NoTopoSuite, extraClientArgs string) float64 {
	s.SkipIfLDPreloadASan()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.CreateGenericVclConfig(s.Containers.Vpp)
	// delete env vars so the next test is started without them
	containers := [2]*Container{s.Containers.ServerApp, s.Containers.ClientApp}
	for _, c := range containers {
		c.AddEnvVar("VCL_DEBUG", "0")
		c.AddEnvVar("LDP_DEBUG", "0")
		c.AddEnvVar("VCL_CONFIG", s.Containers.Vpp.GetContainerWorkDir()+"/vcl.conf")
		c.AddEnvVar("LD_PRELOAD", "/usr/lib/libvcl_ldpreload.so")
		c.AddEnvVar("VCL_APP_SCOPE_LOCAL", "true")
		defer delete(c.EnvVars, "VCL_CONFIG")
		defer delete(c.EnvVars, "LD_PRELOAD")
		defer delete(c.EnvVars, "VCL_APP_SCOPE_LOCAL")
	}
	s.Containers.Vpp.AddEnvVar("VCL_APP_SCOPE_LOCAL", "true")

	s.Containers.ServerApp.Run()
	s.Containers.ClientApp.Run()

	serverAddress := s.Interfaces.Tap.Ip4AddressString()
	serverApp := s.Containers.ServerApp

	cmd := fmt.Sprintf("sh -c \"iperf3 -4 -s --one-off -B %s -p %s --logfile %s\"",
		serverAddress, s.Ports.CutThru, IperfLogFileName(serverApp))
	serverApp.ExecServer(true, cmd)
	defer logIperfServerOutput(serverApp)

	readyCtx, cancelReady := context.WithTimeout(ctx, 3*time.Second)
	err := s.Containers.Vpp.VppInstance.WaitForTCPListener(readyCtx, serverAddress+":"+s.Ports.CutThru, "iperf3-ldp-")
	cancelReady()
	AssertNil(err, fmt.Sprint(err))

	// check for sessions during test run
	go func() {
		defer GinkgoRecover()
		time.Sleep(time.Second * 2)
		o := s.Containers.Vpp.VppInstance.Vppctl("show session verbose")
		Log(o)
		if !(strings.Contains(strings.ToLower(o), "[ct:t]") || strings.Contains(strings.ToLower(o), "[ct:u]")) {
			cancel()
			AssertNil(fmt.Errorf("[CT:T] or [CT:U] not found in output"))
		}
	}()

	cmd = fmt.Sprintf("iperf3 -c %s -t 5 -l 1460 -p %s %s",
		serverAddress, s.Ports.CutThru, extraClientArgs)
	o, err := s.Containers.ClientApp.ExecContext(ctx, true, cmd)

	Log(o)
	AssertNil(err, o)
	result, err := ParseIperfText(o)
	AssertNil(err)

	return result.BitrateMbps
}
