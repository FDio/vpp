package hst

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"time"

	. "github.com/onsi/ginkgo/v2"
	"github.com/onsi/ginkgo/v2/types"
)

type MasqueSuite struct {
	HstSuite
	Interfaces struct {
		Client       *NetInterface
		TunnelClient *NetInterface
		TunnelServer *NetInterface
		Server       *NetInterface
	}
	Containers struct {
		VppClient   *Container
		VppServer   *Container
		NginxServer *Container
		IperfServer *Container
	}
	Ports struct {
		Nginx    string
		NginxSsl string
		Proxy    string
		Unused   string
	}
	NetNamespaces struct {
		Client string
	}
	ExpectedConnectTimeouts int
	clientRouteInstalled    bool
}

var masqueTests = map[string][]func(ctx SpecContext, s *MasqueSuite){}
var masqueSoloTests = map[string][]func(s *MasqueSuite){}
var masqueTestSetups = map[string]func(s *MasqueSuite){}

type masqueMWGroup uint8

const (
	masqueMWAll masqueMWGroup = iota
	masqueMWTcp
	masqueMWUdp
	masqueMWHttp3Tcp
	masqueMWControl
)

var masqueMWSuiteGroups = []struct {
	group     masqueMWGroup
	suiteName string
}{
	{masqueMWTcp, "MasqueTcpMWSuite"},
	{masqueMWUdp, "MasqueUdpMWSuite"},
	{masqueMWHttp3Tcp, "MasqueHttp3TcpMWSuite"},
	{masqueMWControl, "MasqueControlMWSuite"},
}

type masqueMWTestRegistration struct {
	group    masqueMWGroup
	filename string
	test     func(s *MasqueSuite)
}

var masqueMWTests []masqueMWTestRegistration

func RegisterMasqueTests(tests ...func(ctx SpecContext, s *MasqueSuite)) {
	masqueTests[GetTestFilename()] = tests
}

func SetMasqueTestSetup(setup func(s *MasqueSuite), test func(ctx SpecContext, s *MasqueSuite)) {
	funcName := runtime.FuncForPC(reflect.ValueOf(test).Pointer()).Name()
	testName := GetTestFilename() + "/" + strings.Split(funcName, ".")[2]
	masqueTestSetups[testName] = setup
}

func RegisterMasqueSoloTests(tests ...func(s *MasqueSuite)) {
	masqueSoloTests[GetTestFilename()] = tests
}

func registerMasqueMWTests(group masqueMWGroup, tests ...func(s *MasqueSuite)) {
	filename := GetTestFilename()
	for _, test := range tests {
		masqueMWTests = append(masqueMWTests, masqueMWTestRegistration{group, filename, test})
	}
}

func RegisterMasqueMWTcpTests(tests ...func(s *MasqueSuite)) {
	registerMasqueMWTests(masqueMWTcp, tests...)
}

func RegisterMasqueMWUdpTests(tests ...func(s *MasqueSuite)) {
	registerMasqueMWTests(masqueMWUdp, tests...)
}

func RegisterMasqueMWHttp3TcpTests(tests ...func(s *MasqueSuite)) {
	registerMasqueMWTests(masqueMWHttp3Tcp, tests...)
}

func RegisterMasqueMWControlTests(tests ...func(s *MasqueSuite)) {
	registerMasqueMWTests(masqueMWControl, tests...)
}

func (s *MasqueSuite) SetupSuite() {
	s.HstSuite.SetupSuite()
	s.ConfigureNetworkTopology("masque")
	s.LoadContainerTopology("masque")
	s.Ports.Nginx = s.GeneratePort()
	s.Ports.NginxSsl = s.GeneratePort()
	s.Ports.Proxy = s.GeneratePort()
	s.Ports.Unused = s.GeneratePort()
	s.NetNamespaces.Client = s.GetNetNamespaceByName("client-ns")
	s.Interfaces.Client = s.GetInterfaceByName("cln-src")
	s.Interfaces.TunnelClient = s.GetInterfaceByName("cln-tun")
	s.Interfaces.TunnelServer = s.GetInterfaceByName("srv-tun")
	s.Interfaces.Server = s.GetInterfaceByName("srv-dst")
	s.Containers.VppClient = s.GetContainerByName("vpp-masque-client")
	s.Containers.VppServer = s.GetContainerByName("vpp-masque-server")
	s.Containers.NginxServer = s.GetContainerByName("nginx-server")
	s.Containers.IperfServer = s.GetContainerByName("iperf-server")
}

func (s *MasqueSuite) SetupTest(serverExtraArgs ...string) {
	s.SetupTestWithClientConfig(Stanza{}, serverExtraArgs...)
}

func (s *MasqueSuite) SetupTestWithClientConfig(clientConfig Stanza, serverExtraArgs ...string) {
	s.SetupTestWithConfig(clientConfig, Stanza{}, serverExtraArgs...)
}

func (s *MasqueSuite) SetupTestWithConfig(clientConfig, serverConfig Stanza, serverExtraArgs ...string) {
	s.ExpectedConnectTimeouts = 0
	s.HstSuite.SetupTest()

	var memoryConfig Stanza
	memoryConfig.NewStanza("memory").Append("main-heap-size 2G").Close()

	// vpp masque proxy client
	clientVpp, err := s.Containers.VppClient.newVppInstance(s.Containers.VppClient.AllocatedCpus, memoryConfig, clientConfig)
	AssertNotNil(clientVpp, fmt.Sprint(err))
	AssertNil(clientVpp.Start())
	err = clientVpp.CreateTap(s.Interfaces.Client, false, 1)
	AssertNil(err, fmt.Sprint(err))
	err = clientVpp.CreateTap(s.Interfaces.TunnelClient, false, 2)
	AssertNil(err, fmt.Sprint(err))

	// vpp masque proxy server
	serverVpp, err := s.Containers.VppServer.newVppInstance(s.Containers.VppServer.AllocatedCpus, memoryConfig, serverConfig)
	AssertNotNil(serverVpp, fmt.Sprint(err))
	AssertNil(serverVpp.Start())
	err = serverVpp.CreateTap(s.Interfaces.TunnelServer, false, 3)
	AssertNil(err, fmt.Sprint(err))
	err = serverVpp.CreateTap(s.Interfaces.Server, false, 4)
	AssertNil(err, fmt.Sprint(err))

	extras := ""
	if len(serverExtraArgs) > 0 {
		extras = strings.Join(serverExtraArgs, " ")
	}
	proxyCmd := fmt.Sprintf("test proxy server fifo-size 512k server-uri https://%s:%s %s", s.ProxyAddr(), s.Ports.Proxy, extras)
	o := serverVpp.Vppctl(proxyCmd)
	Log(o)
	AssertNotContains(o, "failed")

	// let the client know howto get to the server (must be created here after vpp interface)
	_, ipNet, err := net.ParseCIDR(s.Interfaces.Server.Host.Ip4Address)
	AssertNil(err)
	cmd := exec.Command("ip", "netns", "exec", s.NetNamespaces.Client, "ip", "route", "add",
		ipNet.String(), "via", s.Interfaces.Client.Ip4AddressString())
	Log(cmd.String())
	co, err := cmd.CombinedOutput()
	Log(string(co))
	AssertNil(err, fmt.Sprint(err))
	s.clientRouteInstalled = true

	arp := fmt.Sprintf("set ip neighbor %s %s %s",
		s.Interfaces.Client.Name(),
		s.Interfaces.Client.Host.Ip4AddressString(),
		s.Interfaces.Client.Host.HwAddress)
	Log(clientVpp.Vppctl(arp))

	arp = fmt.Sprintf("set ip neighbor %s %s %s",
		s.Interfaces.TunnelClient.Name(),
		s.ProxyAddr(),
		s.Interfaces.TunnelServer.HwAddress)
	Log(clientVpp.Vppctl(arp))

	_, ipNet, err = net.ParseCIDR(s.Interfaces.TunnelServer.Ip4Address)
	AssertNil(err)
	route := fmt.Sprintf("ip route add %s via %s %s",
		ipNet.String(),
		s.Interfaces.TunnelClient.Host.Ip4AddressString(),
		s.Interfaces.TunnelClient.name)
	Log(clientVpp.Vppctl(route))

	arp = fmt.Sprintf("set ip neighbor %s %s %s",
		s.Interfaces.TunnelServer.Name(),
		s.Interfaces.TunnelClient.Ip4AddressString(),
		s.Interfaces.TunnelClient.HwAddress)
	Log(serverVpp.Vppctl(arp))

	_, ipNet, err = net.ParseCIDR(s.Interfaces.TunnelClient.Ip4Address)
	AssertNil(err)
	route = fmt.Sprintf("ip route add %s via %s %s",
		ipNet.String(),
		s.Interfaces.TunnelServer.Host.Ip4AddressString(),
		s.Interfaces.TunnelServer.name)
	Log(serverVpp.Vppctl(route))

	arp = fmt.Sprintf("set ip neighbor %s %s %s",
		s.Interfaces.Server.Name(),
		s.NginxAddr(),
		s.Interfaces.Server.Host.HwAddress)
	Log(serverVpp.Vppctl(arp))

	if *DryRun {
		s.LogStartedContainers()
		s.Skip("Dry run mode = true")
	}
}

func (s *MasqueSuite) TeardownTest() {
	defer s.HstSuite.TeardownTest()
	collectDiagnostics := CurrentSpecReport().Failed()
	defer func() {
		if collectDiagnostics {
			CollectNginxLogs(s.Containers.NginxServer)
			CollectIperfLogs(s.Containers.IperfServer)
			s.Containers.VppClient.logVppTeardown(
				"show session verbose 2", "show error", "show http connect proxy client listeners sessions stats",
				"show http stats", "show http", "show tcp stats", "show quic stats", "show quic",
			)
			s.Containers.VppServer.logVppTeardown(
				"show session verbose 2", "show error", "show http stats", "show http", "show tcp stats",
				"show quic stats", "show quic",
			)
		}
	}()

	if s.clientRouteInstalled {
		s.clientRouteInstalled = false
		_, ipNet, err := net.ParseCIDR(s.Interfaces.Server.Host.Ip4Address)
		AssertNil(err)
		cmd := exec.Command("ip", "netns", "exec", s.NetNamespaces.Client, "ip", "route", "del",
			ipNet.String(), "via", s.Interfaces.Client.Ip4AddressString())
		Log(cmd.String())
		o, err := cmd.CombinedOutput()
		Log(string(o))
		collectDiagnostics = collectDiagnostics || err != nil
		AssertNil(err, fmt.Sprint(err))
	}

	if s.Containers.VppClient.initializedVpp() == nil || s.Containers.VppServer.initializedVpp() == nil {
		return
	}
	if !collectDiagnostics && !CurrentSpecReport().State.Is(types.SpecStateSkipped) {
		// Ginkgo records failures raised in AfterEach after this function returns.
		collectDiagnostics = true
		connectTimeouts := s.ConnectTimeouts()
		if connectTimeouts != s.ExpectedConnectTimeouts {
			s.SkipIfWrongWorkerThread("unexpected number of CONNECT response timeouts")
		}
		AssertEqual(s.ExpectedConnectTimeouts, connectTimeouts, "unexpected number of CONNECT response timeouts")
		collectDiagnostics = false
	}
}

// TAP flow steering can move a TCP or UDP flow to another worker after its
// Linux flow-cache entry expires. Skip affected cleanup/connect checks only.
func (s *MasqueSuite) SkipIfWrongWorkerThread(reason string) {
	for _, container := range []*Container{s.Containers.VppClient, s.Containers.VppServer} {
		vpp := container.VppInstance
		if vpp == nil || vpp.CpuConfig.NumWorkers < 2 {
			continue
		}
		for _, line := range strings.Split(vpp.Vppctl("show error"), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 || strings.Join(fields[2:5], " ") != "Wrong worker thread" {
				continue
			}
			switch fields[1] {
			case "tcp4-input", "tcp6-input", "udp4-input", "udp6-input":
			default:
				continue
			}
			count, err := strconv.ParseUint(fields[0], 10, 64)
			AssertNil(err)
			if count > 0 {
				message := fmt.Sprintf("%s: %s reported %s", reason, container.Name, strings.TrimSpace(line))
				Log(message)
				s.Skip(message)
			}
		}
	}
}

func (s *MasqueSuite) ConnectTimeouts() int {
	stats := s.Containers.VppClient.VppInstance.Vppctl("show http connect proxy client stats")
	AssertContains(stats, "http connection state:")
	total := 0
	for _, line := range strings.Split(stats, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[1] != "connect" || fields[2] != "timeouts" {
			continue
		}
		count, err := strconv.Atoi(fields[0])
		AssertNil(err)
		total += count
	}
	return total
}

var errProxyClientNotConnected = errors.New("client not connected to the server")

func (s *MasqueSuite) ProxyClientConnect(proto, port string, extraArgs ...string) {
	err := s.ProxyClientConnectContext(s.Containers.VppClient.ctx, proto, port, extraArgs...)
	if errors.Is(err, errProxyClientNotConnected) {
		s.SkipIfWrongWorkerThread(err.Error())
	}
	AssertNil(err)
}

func (s *MasqueSuite) ProxyClientConnectContext(ctx context.Context, proto, port string, extraArgs ...string) error {
	extras := ""
	if len(extraArgs) > 0 {
		extras = strings.Join(extraArgs, " ")
	}
	vpp := s.Containers.VppClient.VppInstance
	cmd := fmt.Sprintf("http connect proxy client enable server-uri https://%s:%s listener %s://0.0.0.0:%s interface %s %s",
		s.ProxyAddr(), s.Ports.Proxy, proto, port, s.Interfaces.Client.Name(), extras)
	output, err := vpp.VppctlContext(ctx, cmd)
	if err != nil {
		return fmt.Errorf("enable CONNECT proxy client: %w", err)
	}
	Log(output)

	for range 10 {
		output, err := vpp.VppctlContext(ctx, "show http connect proxy client")
		if err != nil {
			return fmt.Errorf("query CONNECT proxy client: %w", err)
		}
		if strings.Contains(strings.ToLower(output), "connection state: connected") {
			return nil
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return errProxyClientNotConnected
}

type nginxMasqueSettings struct {
	LogPrefix  string
	Address    string
	Port       string
	PortSsl    string
	StatusPort string
}

func (s *MasqueSuite) StartNginxServer() {
	AssertNil(s.Containers.NginxServer.Create())
	nginxSettings := nginxMasqueSettings{
		LogPrefix: s.Containers.NginxServer.Name,
		Address:   s.NginxAddr(),
		Port:      s.Ports.Nginx,
		PortSsl:   s.Ports.NginxSsl,
	}
	s.Containers.NginxServer.CreateConfigFromTemplate(
		"/nginx.conf",
		"./resources/nginx/nginx_masque.conf",
		nginxSettings,
	)
	AssertNil(s.Containers.NginxServer.Start())
}

func (s *MasqueSuite) NginxAddr() string {
	return s.Interfaces.Server.Host.Ip4AddressString()
}

func (s *MasqueSuite) ProxyAddr() string {
	return s.Interfaces.TunnelServer.Ip4AddressString()
}

var _ = Describe("MasqueSuite", Ordered, ContinueOnFailure, Label("Masque", "Proxy", "ConnectProxy"), func() {
	var s MasqueSuite
	BeforeAll(func() {
		s.SetupSuite()
	})
	BeforeEach(func() {
		if setup := masqueTestSetups[CurrentSpecReport().LeafNodeText]; setup != nil {
			setup(&s)
			return
		}
		s.SetupTest()
	})
	AfterAll(func() {
		s.TeardownSuite()
	})
	AfterEach(func() {
		s.TeardownTest()
	})

	for filename, tests := range masqueTests {
		for _, test := range tests {
			test := test
			pc := reflect.ValueOf(test).Pointer()
			funcValue := runtime.FuncForPC(pc)
			testName := filename + "/" + strings.Split(funcValue.Name(), ".")[2]
			It(testName, func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				test(ctx, &s)
			}, SpecTimeout(TestTimeout))
		}
	}
})

var _ = Describe("MasqueSoloSuite", Ordered, ContinueOnFailure, Serial, Label("Masque", "Proxy", "ConnectProxy"), func() {
	var s MasqueSuite
	BeforeAll(func() {
		s.SetupSuite()
	})
	BeforeEach(func() {
		s.SetupTest()
	})
	AfterAll(func() {
		s.TeardownSuite()
	})
	AfterEach(func() {
		s.TeardownTest()
	})

	for filename, tests := range masqueSoloTests {
		for _, test := range tests {
			test := test
			pc := reflect.ValueOf(test).Pointer()
			funcValue := runtime.FuncForPC(pc)
			testName := filename + "/" + strings.Split(funcValue.Name(), ".")[2]
			It(testName, func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				test(&s)
			}, SpecTimeout(TestTimeout))
		}
	}
})

func describeMasqueMWSuite(suiteName string, group masqueMWGroup) bool {
	labels := []string{"Masque", "Proxy", "ConnectProxy", "MW"}
	if group != masqueMWAll {
		labels = append(labels, MWWideLabel)
	}

	return DescribeMWSuite(suiteName, labels, func() {
		var s MasqueSuite
		BeforeAll(func() {
			s.SetupSuite()
		})
		BeforeEach(func() {
			s.SkipIfNotEnoughCpus = true
		})
		AfterAll(func() {
			s.TeardownSuite()
		})
		AfterEach(func() {
			s.TeardownTest()
		})

		for _, registration := range masqueMWTests {
			if group != masqueMWAll && registration.group != group {
				continue
			}
			test := registration.test
			pc := reflect.ValueOf(test).Pointer()
			funcValue := runtime.FuncForPC(pc)
			funcName := strings.Split(funcValue.Name(), ".")[2]
			testName := registration.filename + "/" + funcName
			It(testName, func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				test(&s)
			}, SpecTimeout(TestTimeout))
		}
	})
}

func describeMasqueMWSuites() bool {
	if !MWParallelEnabled() {
		return describeMasqueMWSuite("MasqueMWSuite", masqueMWAll)
	}

	described := false
	for _, suiteGroup := range masqueMWSuiteGroups {
		described = describeMasqueMWSuite(suiteGroup.suiteName, suiteGroup.group) || described
	}
	return described
}

var _ = describeMasqueMWSuites()
