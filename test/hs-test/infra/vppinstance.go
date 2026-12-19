package hst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.fd.io/govpp/binapi/ethernet_types"

	. "github.com/onsi/ginkgo/v2"
	"github.com/sirupsen/logrus"

	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/af_packet"
	interfaces "go.fd.io/govpp/binapi/interface"
	"go.fd.io/govpp/binapi/interface_types"
	"go.fd.io/govpp/binapi/session"
	"go.fd.io/govpp/binapi/tapv2"
	"go.fd.io/govpp/core"
)

const vppConfigTemplate = `unix {
  nodaemon
  log %[1]s%[4]s
  full-coredump
  coredump-size unlimited
  cli-listen %[1]s%[2]s
  runtime-dir %[1]s/var/run
  %[5]s
}

api-trace {
  on
}

socksvr {
  socket-name %[1]s%[3]s
}

statseg {
  socket-name %[1]s/var/run/vpp/stats.sock
}

plugins {
  plugin default { disable }

  plugin unittest_plugin.so { enable }
  plugin quic_plugin.so { enable }
  plugin quic_unittest_plugin.so { enable }
  plugin quic_quicly_plugin.so { enable }
  plugin quic_quicly_unittest_plugin.so { enable }
  plugin af_packet_plugin.so { enable }
  plugin hs_apps_plugin.so { enable }
  plugin vperf_plugin.so { enable }
  plugin hsi_plugin.so { enable }
  plugin http_plugin.so { enable }
  plugin http_unittest_plugin.so { enable }
  plugin http_static_plugin.so { enable }
  plugin prom_plugin.so { enable }
  plugin tlsopenssl_plugin.so { enable }
  plugin tlspicotls_plugin.so { enable }
  plugin ping_plugin.so { enable }
  plugin nsim_plugin.so { enable }
  plugin mactime_plugin.so { enable }
  plugin arping_plugin.so { enable }
  plugin tap_plugin.so { enable }
  plugin ddos_filter_plugin.so { enable }
}

logging {
  default-log-level %[6]s
  default-syslog-log-level %[6]s
}

`

const (
	defaultCliSocketFilePath = "/var/run/vpp/cli.sock"
	defaultApiSocketFilePath = "/var/run/vpp/api.sock"
	defaultLogFilePath       = "/var/log/vpp/vpp.log"
	startupConfigFilePath    = "/etc/vpp/startup.conf"
	Consistent_qp            = 256

	pcapTraceFileName              = "vppTest.pcap"
	pcapTraceDefaultMaxBytesPerPkt = 1500
)

type VppInstance struct {
	Container        *Container
	AdditionalConfig []Stanza
	Connection       *core.Connection
	ApiStream        api.Stream
	Cpus             []int
	CpuConfig        VppCpuConfig
	pcapTraceEnabled bool
}

type VppCpuConfig struct {
	PinMainCpu         bool
	UseWorkers         bool
	PinWorkersCorelist bool
	RelativeCores      bool
	SkipCores          int
	NumWorkers         int
}

type VppMemTrace struct {
	Count     int      `json:"count"`
	Size      int      `json:"bytes"`
	Sample    string   `json:"sample"`
	Traceback []string `json:"traceback"`
}

func (vpp *VppInstance) getSuite() *HstSuite {
	return vpp.Container.Suite
}

func (vpp *VppInstance) getCliSocket() string {
	return fmt.Sprintf("%s%s", vpp.Container.GetContainerWorkDir(), defaultCliSocketFilePath)
}

// Appends a string to '[host-work-dir]/cli-config.conf'.
// Creates the conf file if it doesn't exist. Used for dry-run mode.
func (vpp *VppInstance) AppendToCliConfig(vppCliConfig string) {
	f, err := os.OpenFile(vpp.Container.GetHostWorkDir()+"/cli-config.conf", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	AssertNil(err)
	_, err = f.Write([]byte(vppCliConfig + "\n"))
	AssertNil(err)
	err = f.Close()
	AssertNil(err)
}

func (vpp *VppInstance) writeStartupConfig(startupFileName, contents string) error {
	c := vpp.Container
	runDir := path.Dir(defaultCliSocketFilePath)
	logDir := path.Dir(defaultLogFilePath)
	configDir := path.Dir(startupConfigFilePath)

	if hostWorkDir := c.GetHostWorkDir(); hostWorkDir != "" {
		for _, dir := range []string{runDir, logDir, configDir} {
			hostDir := filepath.Join(hostWorkDir, dir)
			if info, err := os.Stat(hostDir); err == nil && info.IsDir() {
				continue
			}
			if err := os.MkdirAll(hostDir, 0755); err != nil {
				return err
			}
			// Match mkdir -m 777 on each leaf directory regardless of umask.
			if err := os.Chmod(hostDir, 0777); err != nil {
				return err
			}
		}
		return c.CreateFileInWorkDir(startupConfigFilePath, contents)
	}

	workDir := c.GetContainerWorkDir()
	output, err := c.Exec(false, "mkdir -m 777 -p %q %q %q",
		path.Join(workDir, runDir), path.Join(workDir, logDir), path.Join(workDir, configDir))
	if err != nil {
		return fmt.Errorf("create VPP startup directories in %s: %w (%s)", c.Name, err, output)
	}
	return c.CreateFile(startupFileName, contents)
}

func (vpp *VppInstance) Start() error {
	containerWorkDir := vpp.Container.GetContainerWorkDir()
	var cliConfig string
	if *DryRun {
		cliConfig = fmt.Sprintf("exec %s/cli-config.conf", containerWorkDir)
	}

	// formatting a log message allocates a string that vlib_log keeps in its
	// ring buffer, which the mem-leak report then sees as a live allocation
	logLevel := "debug"
	if *IsLeakCheck {
		logLevel = "disabled"
	}

	configContent := fmt.Sprintf(
		vppConfigTemplate,
		containerWorkDir,
		defaultCliSocketFilePath,
		defaultApiSocketFilePath,
		defaultLogFilePath,
		cliConfig,
		logLevel,
	)
	configContent += vpp.generateVPPCpuConfig()
	for _, c := range vpp.AdditionalConfig {
		configContent += c.ToString()
	}
	startupFileName := path.Join(containerWorkDir, startupConfigFilePath)
	if err := vpp.writeStartupConfig(startupFileName, configContent); err != nil {
		return fmt.Errorf("write VPP startup config for %s: %w", vpp.Container.Name, err)
	}

	// create wrapper script for vppctl with proper CLI socket path
	cliSocket := vpp.getCliSocket()
	cliContent := "#!/usr/bin/bash\nvppctl -s " + cliSocket
	if err := vpp.Container.createFileWithMode("/usr/bin/vppcli", cliContent, 0755); err != nil {
		return err
	}

	if *DryRun {
		Log("%s* Commands to start VPP and VPPCLI:", Colors.pur)
		Log("vpp -c %s", startupFileName)
		Log("vppcli (= vppctl -s %s)%s\n", cliSocket, Colors.rst)
		return nil
	}

	maxReconnectAttempts := 6
	// Replace default logger in govpp with our own
	govppLogger := logrus.New()
	govppLogger.SetOutput(io.MultiWriter(Logger.Writer(), GinkgoWriter))
	core.SetLogger(govppLogger)

	Log("starting vpp")
	if *IsVppDebug {
		// default = 6; VPP will timeout while debugging if there are not enough attempts
		maxReconnectAttempts = 5000
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGQUIT)
		cont := make(chan bool, 1)
		go func() {
			<-sig
			cont <- true
		}()

		vpp.Container.ExecServer(false, "su -c \"vpp -c "+startupFileName+" &> /proc/1/fd/1\"")
		Log("\nRun following command in different terminal:")
		Log("docker exec -it " + vpp.Container.Name + " gdb -ex \"attach $(docker exec " + vpp.Container.Name + " pidof vpp)\"")
		Log("Afterwards press CTRL+\\ to continue")
		<-cont
		Log("continuing...")
	} else {
		// Start VPP
		vpp.Container.ExecServer(false, "su -c \"vpp -c "+startupFileName+" &> /proc/1/fd/1\"")
	}

	Log("connecting to vpp")
	// Connect to VPP and store the connection
	sockAddress := vpp.Container.GetHostWorkDir() + defaultApiSocketFilePath
	conn, connEv, err := govpp.AsyncConnect(
		sockAddress,
		maxReconnectAttempts,
		core.DefaultReconnectInterval)
	if err != nil {
		Log("async connect error: " + fmt.Sprint(err))
		return err
	}
	vpp.Connection = conn

	// ... wait for Connected event
	e := <-connEv
	if e.State != core.Connected {
		Log("connecting to VPP failed: " + fmt.Sprint(e.Error))
		return e.Error
	}

	ch, err := conn.NewStream(
		context.Background(),
		core.WithRequestSize(50),
		core.WithReplySize(50),
		core.WithReplyTimeout(time.Second*5))
	if err != nil {
		Log("creating stream failed: " + fmt.Sprint(err))
		return err
	}
	vpp.ApiStream = ch

	AddReportEntry("VPP version", vpp.Vppctl("show version verbose"), ReportEntryVisibilityNever)

	if *IsPcap {
		vpp.EnablePcapTrace()
	}

	return nil
}

// isRunning reports whether the VPP process is still alive
func (vpp *VppInstance) isRunning() bool {
	pid, err := vpp.Container.Exec(false, "pidof vpp")
	return err == nil && strings.TrimSpace(pid) != ""
}

func (vpp *VppInstance) Stop() {
	pid, err := vpp.Container.Exec(false, "pidof vpp")
	pid = strings.TrimSpace(pid)
	// Stop VPP only if it's still running
	if err == nil {
		Log("Stopping VPP")
		vpp.Container.Exec(false, "bash -c \"kill -15 "+pid+"\"")
	}
}

// StopAndWait waits for VPP to release its sockets before an in-place restart.
func (vpp *VppInstance) StopAndWait() error {
	const stopCommand = `timeout 10s sh -ec '
pids=$(pidof vpp)
kill -TERM $pids
for pid in $pids; do
    while [ -d "/proc/$pid" ]; do
        sleep 0.05
    done
done'`
	Log("Stopping VPP and waiting for it to exit")
	output, err := vpp.Container.Exec(false, stopCommand)
	if err != nil {
		return fmt.Errorf("stop VPP in %s and wait for it to exit: %w (%s)", vpp.Container.Name, err, output)
	}
	return nil
}

func (vpp *VppInstance) Vppctl(command any, arguments ...any) string {
	defer GinkgoRecover()

	output, err := vpp.VppctlContext(vpp.Container.ctx, command, arguments...)

	// If an error occurs, retrieve the caller function's name.
	// If retrieving the caller name fails, fail without any extra steps.
	// If the caller is 'teardown', only log the error instead of failing.
	if err != nil {
		pc, _, _, ok := runtime.Caller(1)
		if !ok {
			// using Fail() should prevent container logs from printing multiple times
			Fail(fmt.Sprint(err))
		} else {
			fn := runtime.FuncForPC(pc)
			// check for TeardownTest and TeardownSuite because a test may contain the word 'Teardown'
			if fn != nil && (strings.Contains(fn.Name(), "TeardownTest") || strings.Contains(fn.Name(), "TeardownSuite")) {
				Log("* vppctl failed during teardown (ignoring errors): %v", err)
			} else {
				Fail(fmt.Sprint(err))
			}
		}
	}

	return output
}

// VppctlContext runs a CLI command with the caller's context and returns any execution error.
func (vpp *VppInstance) VppctlContext(ctx context.Context, command any, arguments ...any) (string, error) {
	vppCliCommand := formatExecCommand(command, arguments)
	if *DryRun {
		vpp.AppendToCliConfig(vppCliCommand)
		return fmt.Sprintf("Command added to '%s/cli-config.conf': %s", vpp.Container.GetContainerWorkDir(), vppCliCommand), nil
	}
	output, err := vpp.execVppctl(ctx, vppCliCommand)
	if err == nil {
		err = ctx.Err()
	}
	return output, err
}

func (vpp *VppInstance) execVppctl(ctx context.Context, command string) (string, error) {
	return vpp.Container.ExecContext(ctx, false, "vppctl -s %q %s", vpp.getCliSocket(), command)
}

type VppNodeCounter struct {
	Name  string `json:"name"`
	Node  string `json:"node"`
	Count uint64 `json:"count"`
}

// GetNodeCounters returns nonzero node counters summed across VPP threads.
func (vpp *VppInstance) GetNodeCounters() []VppNodeCounter {
	var counters []VppNodeCounter
	output := vpp.Vppctl("show errors | json")
	AssertNil(json.Unmarshal([]byte(output), &counters), "decode error counters from %s", vpp.Container.Name)
	return counters
}

// SessionState returns vpp's view of its sessions and apps, to log when a transfer stops: sessions
// with their fifos' fill and notification flags, the events queued to each app and not yet read,
// the session events vpp still holds, session errors and the runtime counters that show vpp still
// runs its nodes. Failed commands are reported in the output rather than failing the test
func (vpp *VppInstance) SessionState(ctx context.Context) string {
	var b strings.Builder
	commands := []string{"show session verbose 2", "show app mq", "show session events",
		"show session stats", "show error", "show runtime"}
	for _, command := range commands {
		output, err := vpp.VppctlContext(ctx, command)
		if err != nil {
			output += fmt.Sprintf("(%v)\n", err)
		}
		fmt.Fprintf(&b, "%s %s:\n%s\n", vpp.Container.Name, command, output)
	}
	return b.String()
}

func (vpp *VppInstance) GetSessionStat(stat string) int {
	o := vpp.Vppctl("show session stats")
	Log(o)
	for _, line := range strings.Split(o, "\n") {
		if strings.Contains(line, stat) {
			tokens := strings.Split(strings.TrimSpace(line), " ")
			val, err := strconv.Atoi(tokens[0])
			if err != nil {
				Fail("failed to parse stat value %s" + fmt.Sprint(err))
				return 0
			}
			return val
		}
	}
	return 0
}

func (vpp *VppInstance) WaitForApp(appName string, timeout int) {
	Log("waiting for app " + appName)
	for range timeout {
		o := vpp.Vppctl("show app")
		if strings.Contains(o, appName) {
			return
		}
		time.Sleep(1 * time.Second)
	}
	AssertNil(1, "Timeout while waiting for app '%s'", appName)
}

func (vpp *VppInstance) WaitForTCPListener(ctx context.Context, endpoint, appNamePrefix string) error {
	Log("waiting for TCP listener on %s for app %q", endpoint, appNamePrefix)
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()

	var listeners string
	for {
		output, err := vpp.execVppctl(ctx, "show session listeners tcp")
		if err != nil {
			return fmt.Errorf("query TCP listener on %s: %w\n%s\nLast listener output\n%s", endpoint, err, output, listeners)
		}
		listeners = output
		for line := range strings.SplitSeq(listeners, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || !strings.HasPrefix(fields[2], appNamePrefix) {
				continue
			}
			localEndpoint, _, _ := strings.Cut(fields[1], "->")
			if localEndpoint == endpoint {
				Log("TCP listener ready on %s for app %q", endpoint, fields[2])
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for TCP listener on %s: %w\nLast listener output\n%s", endpoint, ctx.Err(), listeners)
		case <-poll.C:
		}
	}
}

type AfPacketOption func(*af_packet.AfPacketCreateV3)

func WithNumRxQueues(numRxQueues uint16) AfPacketOption {
	return func(cfg *af_packet.AfPacketCreateV3) {
		cfg.NumRxQueues = numRxQueues
	}
}

func WithNumTxQueues(numTxQueues uint16) AfPacketOption {
	return func(cfg *af_packet.AfPacketCreateV3) {
		cfg.NumTxQueues = numTxQueues
	}
}

func (vpp *VppInstance) createAfPacket(veth *NetInterface, IPv6 bool, opts ...AfPacketOption) (interface_types.InterfaceIndex, error) {
	var ipAddress string
	var err error
	veth.vppName = "host-" + veth.Name()
	hwAddressCmd := ""

	if *DryRun {
		if IPv6 {
			if ipAddress, err = veth.Ip6AddrAllocator.NewIp6InterfaceAddress(veth.Host.NetworkNumber); err == nil {
				veth.Ip6Address = ipAddress
			}
		} else {
			if ipAddress, err = veth.Ip4AddrAllocator.NewIp4InterfaceAddress(veth.Host.NetworkNumber); err == nil {
				veth.Ip4Address = ipAddress
			}
		}
		if err != nil {
			return 0, err
		}

		if veth.HwAddress != (MacAddress{}) {
			hwAddressCmd = fmt.Sprintf("hw-addr %s", veth.HwAddress.String())
		}

		vppCliConfig := fmt.Sprintf(
			"create host-interface name %s %s\n"+
				"set int state %s up\n"+
				"set int ip addr %s %s\n",
			veth.Name(),
			hwAddressCmd,
			veth.VppName(),
			veth.VppName(), ipAddress)
		vpp.AppendToCliConfig(vppCliConfig)
		Log("%s* Interface added:\n%s%s", Colors.grn, vppCliConfig, Colors.rst)
		return 1, nil
	}

	createReq := &af_packet.AfPacketCreateV3{
		Mode:            1,
		UseRandomHwAddr: true,
		HostIfName:      veth.Name(),
		Flags:           af_packet.AfPacketFlags(11),
	}
	if veth.HwAddress != (MacAddress{}) {
		createReq.UseRandomHwAddr = false
		createReq.HwAddr = veth.HwAddress
	}

	// Apply all optional configs
	for _, opt := range opts {
		opt(createReq)
	}
	Log("create af-packet interface " + veth.Name())
	if err := vpp.ApiStream.SendMsg(createReq); err != nil {
		return 0, err
	}
	replymsg, err := vpp.ApiStream.RecvMsg()
	if err != nil {
		return 0, err
	}
	reply := replymsg.(*af_packet.AfPacketCreateV3Reply)
	err = api.RetvalToVPPApiError(reply.Retval)
	if err != nil {
		return 0, err
	}

	veth.Index = reply.SwIfIndex

	// Get mac
	if err := vpp.ApiStream.SendMsg(&interfaces.SwInterfaceDump{
		SwIfIndex: reply.SwIfIndex,
	}); err != nil {
		return 0, err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return 0, err
	}
	ifDetails := replymsg.(*interfaces.SwInterfaceDetails)
	veth.HwAddress = ifDetails.L2Address

	// Set to up
	upReq := &interfaces.SwInterfaceSetFlags{
		SwIfIndex: veth.Index,
		Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
	}

	Log("set af-packet interface " + veth.Name() + " up")
	if err := vpp.ApiStream.SendMsg(upReq); err != nil {
		return 0, err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return 0, err
	}
	reply2 := replymsg.(*interfaces.SwInterfaceSetFlagsReply)
	if err = api.RetvalToVPPApiError(reply2.Retval); err != nil {
		return 0, err
	}

	// Add address
	if veth.AddressWithPrefix(IPv6) == (AddressWithPrefix{}) {
		if IPv6 {
			if ipAddress, err = veth.Ip6AddrAllocator.NewIp6InterfaceAddress(veth.Host.NetworkNumber); err == nil {
				veth.Ip6Address = ipAddress
			}
		} else {
			if ipAddress, err = veth.Ip4AddrAllocator.NewIp4InterfaceAddress(veth.Host.NetworkNumber); err == nil {
				veth.Ip4Address = ipAddress
			}
		}
		if err != nil {
			return 0, err
		}
	}
	addressReq := &interfaces.SwInterfaceAddDelAddress{
		IsAdd:     true,
		SwIfIndex: veth.Index,
		Prefix:    veth.AddressWithPrefix(IPv6),
	}

	Log("af-packet interface " + veth.Name() + " add address " + ipAddress)
	if err := vpp.ApiStream.SendMsg(addressReq); err != nil {
		return 0, err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return 0, err
	}
	reply3 := replymsg.(*interfaces.SwInterfaceAddDelAddressReply)
	err = api.RetvalToVPPApiError(reply3.Retval)
	if err != nil {
		return 0, err
	}

	return veth.Index, nil
}

func (vpp *VppInstance) addAppNamespace(
	secret uint64,
	ifx interface_types.InterfaceIndex,
	namespaceId string,
) error {
	req := &session.AppNamespaceAddDelV4{
		IsAdd:       true,
		Secret:      secret,
		SwIfIndex:   ifx,
		NamespaceID: namespaceId,
		SockName:    defaultApiSocketFilePath,
	}

	Log("add app namespace " + namespaceId)
	if err := vpp.ApiStream.SendMsg(req); err != nil {
		return err
	}
	replymsg, err := vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	reply := replymsg.(*session.AppNamespaceAddDelV4Reply)
	if err = api.RetvalToVPPApiError(reply.Retval); err != nil {
		return err
	}

	sessionReq := &session.SessionEnableDisable{
		IsEnable: true,
	}

	Log("enable app namespace " + namespaceId)
	if err := vpp.ApiStream.SendMsg(sessionReq); err != nil {
		return err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	reply2 := replymsg.(*session.SessionEnableDisableReply)
	if err = api.RetvalToVPPApiError(reply2.Retval); err != nil {
		return err
	}

	return nil
}

func (vpp *VppInstance) CreateTap(tap *NetInterface, IPv6 bool, tapId uint32) error {
	numRxQueues := uint16(max(1, vpp.CpuConfig.NumWorkers))
	tapFlags := Consistent_qp
	// Set the VPP interface name up front because dry-run does not receive an API reply.
	tap.name = fmt.Sprintf("tap%d", tapId)
	tap.vppName = tap.name

	if *DryRun {
		flagsCli := "consistent-qp"
		ipAddressVpp := ""
		ipAddressHost := ""
		hwAddressCmd := ""
		hostBridgeCmd := ""

		if IPv6 {
			if tap.Host.Ip6Address != "" {
				ipAddressHost = "host-ip6-addr " + tap.Host.Ip6Address
			}
			ipAddressVpp = tap.Ip6Address
		} else {
			if tap.Host.Ip4Address != "" {
				ipAddressHost = "host-ip4-addr " + tap.Host.Ip4Address
			}
			ipAddressVpp = tap.Ip4Address
		}

		if tap.HwAddress != (MacAddress{}) {
			hwAddressCmd = "hw-addr " + tap.HwAddress.String()
		}
		if tap.Bridge != "" {
			hostBridgeCmd = "host-bridge " + tap.Bridge
		}

		vppCliConfig := fmt.Sprintf("create tap id %d host-if-name %s %s %s num-rx-queues %d num-tx-queues %d %s %s\n"+
			"set int ip addr tap%d %s\n"+
			"set int state tap%d up\n",
			tapId,
			tap.Host.Name(),
			ipAddressHost,
			hostBridgeCmd,
			numRxQueues,
			numRxQueues+1,
			hwAddressCmd,
			flagsCli,
			tapId,
			ipAddressVpp,
			tapId,
		)
		vpp.AppendToCliConfig(vppCliConfig)
		Log("%s* Interface added:\n%s%s", Colors.grn, vppCliConfig, Colors.rst)
		return nil
	}

	createTapReq := &tapv2.TapCreateV3{
		ID:            tapId,
		HostIfNameSet: true,
		HostIfName:    tap.Host.Name(),
		NumRxQueues:   numRxQueues,
		NumTxQueues:   numRxQueues + 1,
		TapFlags:      tapv2.TapFlags(tapFlags),
		UseRandomMac:  true,
	}
	if tap.Host.Ip4Address != "" {
		createTapReq.HostIP4PrefixSet = true
		createTapReq.HostIP4Prefix = tap.Host.Ip4AddressWithPrefix()
	}
	if tap.Host.Ip6Address != "" {
		createTapReq.HostIP6PrefixSet = true
		createTapReq.HostIP6Prefix = tap.Host.Ip6AddressWithPrefix()
	}
	if tap.Bridge != "" {
		createTapReq.HostBridgeSet = true
		createTapReq.HostBridge = tap.Bridge
	}

	if tap.HwAddress != (MacAddress{}) {
		createTapReq.UseRandomMac = false
		createTapReq.MacAddress = tap.HwAddress
	}

	Log("create tap interface " + tap.Name() + " num-rx-queues " + strconv.Itoa(int(numRxQueues)))
	// Create tap interface
	if err := vpp.ApiStream.SendMsg(createTapReq); err != nil {
		return err
	}
	replymsg, err := vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	reply := replymsg.(*tapv2.TapCreateV3Reply)
	if err = api.RetvalToVPPApiError(reply.Retval); err != nil {
		return err
	}
	tap.Index = reply.SwIfIndex

	// Get name and mac
	if err := vpp.ApiStream.SendMsg(&interfaces.SwInterfaceDump{
		SwIfIndex: reply.SwIfIndex,
	}); err != nil {
		return err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	ifDetails := replymsg.(*interfaces.SwInterfaceDetails)
	tap.name = ifDetails.InterfaceName
	tap.vppName = ifDetails.InterfaceName
	tap.HwAddress = ifDetails.L2Address

	// Add address
	addAddressReq := &interfaces.SwInterfaceAddDelAddress{
		IsAdd:     true,
		SwIfIndex: reply.SwIfIndex,
		Prefix:    tap.AddressWithPrefix(IPv6),
	}

	Log("tap interface " + tap.Name() + " add address " + tap.Ip4Address)
	if err := vpp.ApiStream.SendMsg(addAddressReq); err != nil {
		return err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	reply2 := replymsg.(*interfaces.SwInterfaceAddDelAddressReply)
	if err = api.RetvalToVPPApiError(reply2.Retval); err != nil {
		return err
	}

	// Set interface to up
	upReq := &interfaces.SwInterfaceSetFlags{
		SwIfIndex: reply.SwIfIndex,
		Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
	}

	Log("set tap interface " + tap.Name() + " up")
	if err := vpp.ApiStream.SendMsg(upReq); err != nil {
		return err
	}
	replymsg, err = vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	reply3 := replymsg.(*interfaces.SwInterfaceSetFlagsReply)
	if err = api.RetvalToVPPApiError(reply3.Retval); err != nil {
		return err
	}

	// Get host mac
	netIntf, err := net.InterfaceByName(tap.Host.Name())
	if err == nil {
		tap.Host.HwAddress, _ = ethernet_types.ParseMacAddress(netIntf.HardwareAddr.String())
	}

	if IPv6 {
		timeoutCounter := 1.0
		for {
			if timeoutCounter <= 5 {
				Log("Waiting for 'tentative' flag to disappear [%vs/5s]", timeoutCounter)
				out, err := vpp.Container.Exec(false, "ip -6 addr show dev %s", tap.Host.Name())
				if err != nil {
					Log(out)
					return err
				}
				if !strings.Contains(out, "tentative") {
					break
				}
				time.Sleep(time.Millisecond * 500)
				timeoutCounter += 0.5
			} else {
				return errors.New("tentative flag did not disappear in time")
			}
		}
	}

	// we can configure netns via vpp api but in that case namespace must be visible in vpp container too,
	// which is problematic to achieve
	if tap.Host.NetworkNamespace != "" {
		err = linkSetNetns(tap.Host.name, tap.Host.NetworkNamespace)
		AssertNil(err, fmt.Sprint(err))
		err = addAddress(tap.Host.name, tap.Host.Ip4Address, tap.Host.NetworkNamespace)
		AssertNil(err, fmt.Sprint(err))
	}

	return nil
}

func (vpp *VppInstance) DeleteTap(tapInterface *NetInterface) error {
	deleteReq := &tapv2.TapDeleteV2{
		SwIfIndex: tapInterface.Index,
	}
	Log("delete tap interface " + tapInterface.Name())
	if err := vpp.ApiStream.SendMsg(deleteReq); err != nil {
		return err
	}
	replymsg, err := vpp.ApiStream.RecvMsg()
	if err != nil {
		return err
	}
	reply := replymsg.(*tapv2.TapDeleteV2Reply)
	if err = api.RetvalToVPPApiError(reply.Retval); err != nil {
		return err
	}
	return nil
}

func (vpp *VppInstance) saveLogs() {
	logTarget := vpp.getSuite().getLogDirPath() + "vppinstance-" + vpp.Container.BaseName + ".log"
	logSource := vpp.Container.GetHostWorkDir() + defaultLogFilePath
	cmd := exec.Command("cp", logSource, logTarget)
	Log(cmd.String())
	cmd.Run()
	os.Chmod(logTarget, 0666)
}

func (vpp *VppInstance) Disconnect() {
	vpp.Connection.Disconnect()
	vpp.ApiStream.Close()
}

func (vpp *VppInstance) setDefaultCpuConfig() {
	vpp.CpuConfig.PinMainCpu = true
	vpp.CpuConfig.UseWorkers = true
	vpp.CpuConfig.PinWorkersCorelist = true
	vpp.CpuConfig.RelativeCores = false
	vpp.CpuConfig.SkipCores = 0
	vpp.CpuConfig.NumWorkers = 0
}

func (vpp *VppInstance) generateVPPCpuConfig() string {
	var c Stanza
	var s string
	startCpu := 0
	if len(vpp.Cpus) < 1 {
		return ""
	}

	c.NewStanza("cpu")

	if vpp.CpuConfig.RelativeCores {
		c.Append("relative")
		Log("relative")
	}

	// If skip-cores is valid, use as start value to assign main/workers CPUs
	if vpp.CpuConfig.SkipCores != 0 {
		c.Append(fmt.Sprintf("skip-cores %d", vpp.CpuConfig.SkipCores))
		Log(fmt.Sprintf("skip-cores %d", vpp.CpuConfig.SkipCores))
	}

	if len(vpp.Cpus) > vpp.CpuConfig.SkipCores {
		startCpu = vpp.CpuConfig.SkipCores
	}

	if vpp.CpuConfig.PinMainCpu {
		if vpp.CpuConfig.RelativeCores {
			c.Append(fmt.Sprintf("main-core %d", startCpu))
			Log(fmt.Sprintf("main-core %d", startCpu))
		} else {
			c.Append(fmt.Sprintf("main-core %d", vpp.Cpus[startCpu]))
			Log(fmt.Sprintf("main-core %d", vpp.Cpus[startCpu]))
		}
	}

	workers := vpp.Cpus[startCpu+1:]
	workersRelativeCpu := startCpu + 1
	vpp.CpuConfig.NumWorkers = len(workers)

	if len(workers) > 0 && vpp.CpuConfig.UseWorkers {
		if vpp.CpuConfig.PinWorkersCorelist {
			for i := range workers {
				if i != 0 {
					s = s + ", "
				}

				if vpp.CpuConfig.RelativeCores {
					s = s + fmt.Sprintf("%d", workersRelativeCpu)
					workersRelativeCpu++
				} else {
					s = s + fmt.Sprintf("%d", workers[i])
				}

			}
			c.Append(fmt.Sprintf("corelist-workers %s", s))
			Log("corelist-workers " + s)
		} else {
			s = fmt.Sprintf("%d", len(workers))
			c.Append(fmt.Sprintf("workers %s", s))
			Log("workers " + s)
		}
	}

	return c.Close().ToString()
}

// EnableMemoryTrace enables memory traces of VPP main-heap
func (vpp *VppInstance) EnableMemoryTrace() {
	Log(vpp.Vppctl("memory-trace on main-heap"))
}

// GetMemoryTrace dumps memory traces for analysis
func (vpp *VppInstance) GetMemoryTrace() ([]VppMemTrace, error) {
	var trace []VppMemTrace
	Log(vpp.Vppctl("save memory-trace trace.json"))
	err := vpp.Container.GetFile("/tmp/trace.json", "/tmp/trace.json")
	if err != nil {
		return nil, err
	}
	fileBytes, err := os.ReadFile("/tmp/trace.json")
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(fileBytes, &trace)
	if err != nil {
		return nil, err
	}
	return trace, nil
}

// Frames that are noise on their own, no matter who called them.
var defaultMemLeakReportNoiseFrames = []string{
	"unix_cli",
	"vlib_buffer_validate_alloc_free",
	"tap_device_input_one_inline",
	"tw_timer_expire_timers_internal",
	"http_add_postponed_ho_cleanups",
}

// Frame pairs {callee, caller} for generic helpers that are noise only under one
// specific caller. Frames must be adjacent, callee first. Traceback is capped at
// 12 frames, so anchor pairs deep in the stack.
var defaultMemLeakReportNoiseFramePairs = [][2]string{
	// The trace dump captures its own output path before freeing it.
	{"format", "save_memory_trace"},
	// Timer wheels retain the fast-slot bitmap for reuse.
	{"clib_bitmap_set", "timer_add"},
	// per worker scratch vectors, grow to a high-water mark and are never freed
	{"_vec_validate", "session_tx_burst_inline"},
	// the same in release builds, which inline the validate into the helpers
	{"_vec_realloc_internal", "session_tx_burst_stream"},
	{"_vec_realloc_internal", "session_tx_burst_dgram"},
	// These pools retain their free bitmap and free-index vector for reuse.
	{"_pool_put_index", "session_event_dispatch_io"},
	{"_pool_put_index", "hcs_session_free"},
}

// memTraceIsReportNoise reports whether a trace is expected noise and what matched.
func memTraceIsReportNoise(trace VppMemTrace) (bool, string) {
	for i := 0; i < len(trace.Traceback); i++ {
		for j := 0; j < len(defaultMemLeakReportNoiseFrames); j++ {
			if strings.Contains(trace.Traceback[i], defaultMemLeakReportNoiseFrames[j]) {
				return true, defaultMemLeakReportNoiseFrames[j]
			}
		}
		if i+1 >= len(trace.Traceback) {
			continue
		}
		for j := 0; j < len(defaultMemLeakReportNoiseFramePairs); j++ {
			pair := defaultMemLeakReportNoiseFramePairs[j]
			if strings.Contains(trace.Traceback[i], pair[0]) &&
				strings.Contains(trace.Traceback[i+1], pair[1]) {
				return true, pair[0] + " <- " + pair[1]
			}
		}
	}
	return false, ""
}

// memTracesSuppressReportNoise filters out expected allocations unrelated to the code under test.
func memTracesSuppressReportNoise(traces []VppMemTrace) []VppMemTrace {
	var filtered []VppMemTrace
	for i := range traces {
		noise, match := memTraceIsReportNoise(traces[i])
		if noise {
			Log("mem trace suppressed as report noise [%s]: %d byte(s) in %d allocation(s) from %s",
				match, traces[i].Size, traces[i].Count, strings.Join(traces[i].Traceback, " <- "))
			continue
		}
		filtered = append(filtered, traces[i])
	}
	return filtered
}

// MemLeakCheck compares memory traces at different point in time, analyzes if memory leaks happen and produces report
// Returns total leaked bytes and allocations.
func (vpp *VppInstance) MemLeakCheck(first, second []VppMemTrace) (int, int) {
	report, totalBytes, totalCounts := memLeakReport(first, second)
	summary := fmt.Sprintf("\nSUMMARY: %d byte(s) leaked in %d allocation(s)\n", totalBytes, totalCounts)
	AddReportEntry(summary, report)
	return totalBytes, totalCounts
}

func memTraceKey(trace VppMemTrace) string {
	if len(trace.Traceback) == 0 {
		return "s" + trace.Sample
	}
	var key strings.Builder
	key.WriteByte('t')
	for _, frame := range trace.Traceback {
		key.WriteString(strconv.Itoa(len(frame)))
		key.WriteByte(':')
		key.WriteString(frame)
	}
	return key.String()
}

func memTracesByStack(traces []VppMemTrace) []VppMemTrace {
	var grouped []VppMemTrace
	indices := make(map[string]int, len(traces))
	for _, trace := range traces {
		key := memTraceKey(trace)
		index, found := indices[key]
		if !found {
			indices[key] = len(grouped)
			grouped = append(grouped, trace)
		} else {
			grouped[index].Size += trace.Size
			grouped[index].Count += trace.Count
		}
	}
	return grouped
}

func memLeakReport(first, second []VppMemTrace) (string, int, int) {
	totalBytes := 0
	totalCounts := 0
	trace1 := memTracesByStack(memTracesSuppressReportNoise(first))
	trace2 := memTracesByStack(memTracesSuppressReportNoise(second))
	baseline := make(map[string]VppMemTrace, len(trace1))
	for _, trace := range trace1 {
		baseline[memTraceKey(trace)] = trace
	}
	report := ""
	for _, trace := range trace2 {
		deltaBytes, deltaCounts := trace.Size, trace.Count
		if previous, found := baseline[memTraceKey(trace)]; found {
			deltaBytes -= previous.Size
			deltaCounts -= previous.Count
			if deltaBytes <= 0 {
				continue
			}
			report += fmt.Sprintf("grow %d byte(s) in %d allocation(s) from:\n", deltaBytes, deltaCounts)
		} else {
			report += fmt.Sprintf("\nleak of %d byte(s) in %d allocation(s) from:\n", deltaBytes, deltaCounts)
		}
		for j, frame := range trace.Traceback {
			report += fmt.Sprintf("\t#%d %s\n", j, frame)
		}
		totalBytes += deltaBytes
		totalCounts += deltaCounts
	}
	return report, totalBytes, totalCounts
}

// CollectEventLogs saves event logs to the test execution directory
func (vpp *VppInstance) CollectEventLogs() {
	Log(vpp.Vppctl("event-logger save event_log"))
	targetDir := vpp.Container.Suite.getLogDirPath()
	err := vpp.Container.GetFile("/tmp/event_log", targetDir+"/"+vpp.Container.Name+"-event_log")
	if err != nil {
		Log(fmt.Sprint(err))
	}
}

// EnablePcapTrace enables packet capture on all interfaces and maximum 10000 packets
func (vpp *VppInstance) EnablePcapTrace() {
	vpp.EnablePcapTraceMaxBytes(pcapTraceDefaultMaxBytesPerPkt)
}

// EnablePcapTraceMaxBytes enables packet capture on all interfaces and maximum 10000 packets,
// capturing at most 'maxBytesPerPkt' bytes of each packet
func (vpp *VppInstance) EnablePcapTraceMaxBytes(maxBytesPerPkt int) {
	// VPP rejects a capture while another one is running
	if vpp.pcapTraceEnabled {
		vpp.DisablePcapTrace()
	}
	Log(vpp.Vppctl("pcap trace rx tx max 10000 max-bytes-per-pkt %d intfc any file %s",
		maxBytesPerPkt, pcapTraceFileName))
	vpp.pcapTraceEnabled = true
}

// DisablePcapTrace stops packet capture and saves it to a file inside the container
func (vpp *VppInstance) DisablePcapTrace() {
	Log(vpp.Vppctl("pcap trace off"))
	vpp.pcapTraceEnabled = false
}

// PcapTracePath is where CollectPcapTrace saves the packet capture of this instance
func (vpp *VppInstance) PcapTracePath() string {
	// BaseName, not Name: same reasoning as in Container.saveLogs()
	return vpp.Container.Suite.getLogDirPath() + vpp.Container.BaseName + ".pcap"
}

// CollectPcapTrace stops packet capture and saves it to the test execution directory
func (vpp *VppInstance) CollectPcapTrace() {
	vpp.DisablePcapTrace()
	err := vpp.Container.GetFile("/tmp/"+pcapTraceFileName, vpp.PcapTracePath())
	if err != nil {
		Log(fmt.Sprint(err))
	}
}
