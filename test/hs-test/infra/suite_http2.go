package hst

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"fd.io/hs-test/h2spec_extras"
	. "github.com/onsi/ginkgo/v2"
	h2specClient "github.com/summerwind/h2spec/client"
	"github.com/summerwind/h2spec/config"
	"github.com/summerwind/h2spec/generic"
	"github.com/summerwind/h2spec/hpack"
	"github.com/summerwind/h2spec/http2"
	"github.com/summerwind/h2spec/spec"
	xhttp2 "golang.org/x/net/http2"
)

var h2Tests = map[string][]func(s *Http2Suite){}
var h2SoloTests = map[string][]func(s *Http2Suite){}
var h2MWTests = map[string][]func(s *Http2Suite){}
var h2StartupConfigs = map[string]Stanza{}

type Http2Suite struct {
	HstSuite
	Interfaces struct {
		Tap *NetInterface
	}
	Containers struct {
		Vpp         *Container
		Curl        *Container
		H2load      *Container
		NginxServer *Container
	}
	Ports struct {
		Port1      string
		Port1AsInt int
		Port2      string
	}
}

func RegisterH2Tests(tests ...func(s *Http2Suite)) {
	h2Tests[GetTestFilename()] = tests
}
func RegisterH2SoloTests(tests ...func(s *Http2Suite)) {
	h2SoloTests[GetTestFilename()] = tests
}
func RegisterH2MWTests(tests ...func(s *Http2Suite)) {
	h2MWTests[GetTestFilename()] = tests
}

func SetHttp2TestStartupConfig(config Stanza, tests ...func(s *Http2Suite)) {
	filename := GetTestFilename()
	for _, test := range tests {
		funcName := runtime.FuncForPC(reflect.ValueOf(test).Pointer()).Name()
		h2StartupConfigs[filename+"/"+strings.Split(funcName, ".")[2]] = config
	}
}

func (s *Http2Suite) SetupSuite() {
	s.HstSuite.SetupSuite()
	s.ConfigureNetworkTopology("tap")
	s.LoadContainerTopology("single")
	s.Interfaces.Tap = s.GetInterfaceByName("htapvpp")
	s.Containers.Vpp = s.GetContainerByName("vpp")
	s.Containers.Curl = s.GetContainerByName("curl")
	s.Containers.H2load = s.GetContainerByName("h2load")
	s.Containers.NginxServer = s.GetTransientContainerByName("nginx-server")
	s.Ports.Port1 = s.GeneratePort()
	s.Ports.Port2 = s.GeneratePort()
	var err error
	s.Ports.Port1AsInt, err = strconv.Atoi(s.Ports.Port1)
	AssertNil(err)
}

func (s *Http2Suite) SetupTest(startupConf ...Stanza) {
	s.HstSuite.SetupTest()

	// Setup test conditions
	var sessionConfig Stanza
	sessionConfig.NewStanza("session").Append("enable").Append("use-app-socket-api").Close()
	var memoryConfig Stanza
	memoryConfig.NewStanza("memory").Append("main-heap-size 2G").Close()

	var customStartupConf1 Stanza
	var customStartupConf2 Stanza
	if len(startupConf) > 0 {
		customStartupConf1 = startupConf[0]
		if len(startupConf) > 1 {
			customStartupConf2 = startupConf[1]
		}
	}

	vpp, _ := s.Containers.Vpp.newVppInstance(s.Containers.Vpp.AllocatedCpus, memoryConfig, sessionConfig,
		customStartupConf1, customStartupConf2)

	AssertNil(vpp.Start())
	AssertNil(vpp.CreateTap(s.Interfaces.Tap, false, 1), "failed to create tap interface")

	if *DryRun {
		s.LogStartedContainers()
		s.Skip("Dry run mode = true")
	}

	// VPP drops packets that wait for arp, so a first connect to the host would wait for a syn
	// retransmit, which takes longer than the shortest client timeouts
	vpp.Vppctl("set ip neighbor %s %s %s", s.Interfaces.Tap.Name(), s.HostAddr(), s.Interfaces.Tap.Host.HwAddress)
}

func (s *Http2Suite) TeardownTest() {
	defer s.HstSuite.TeardownTest()
	if CurrentSpecReport().Failed() {
		s.Containers.Vpp.logVppTeardown("show session verbose 2", "show error", "show http stats", "show http")
	}
}

func (s *Http2Suite) VppAddr() string {
	return s.Interfaces.Tap.Ip4AddressString()
}

func (s *Http2Suite) HostAddr() string {
	return s.Interfaces.Tap.Host.Ip4AddressString()
}

func (s *Http2Suite) CreateNginxServer() {
	AssertNil(s.Containers.NginxServer.Create())
	nginxSettings := struct {
		LogPrefix string
		Address   string
		Port      string
		PortSsl   string
		Http2     string
		Timeout   int
		ListenIp6 bool
	}{
		LogPrefix: s.Containers.NginxServer.Name,
		Address:   s.Interfaces.Tap.Host.Ip4AddressString(),
		Port:      s.Ports.Port1,
		PortSsl:   s.Ports.Port2,
		Http2:     "on",
		Timeout:   600,
		ListenIp6: false,
	}
	s.Containers.NginxServer.CreateConfigFromTemplate(
		"/nginx.conf",
		"./resources/nginx/nginx_server.conf",
		nginxSettings,
	)
}

var _ = Describe("Http2Suite", Ordered, ContinueOnFailure, Label("HTTP", "HTTP2"), func() {
	var s Http2Suite
	BeforeAll(func() {
		s.SetupSuite()
	})
	BeforeEach(func() {
		s.SetupTest(h2StartupConfigs[CurrentSpecReport().LeafNodeText])
	})
	AfterAll(func() {
		s.TeardownSuite()
	})
	AfterEach(func() {
		s.TeardownTest()
	})

	for filename, tests := range h2Tests {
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

var _ = Describe("Http2SoloSuite", Ordered, ContinueOnFailure, Serial, Label("HTTP", "HTTP2", "Solo"), func() {
	var s Http2Suite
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

	for filename, tests := range h2SoloTests {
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

var _ = DescribeMWSuite("Http2MWSuite", []string{"HTTP", "HTTP2", "MW"}, func() {
	var s Http2Suite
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

	for filename, tests := range h2MWTests {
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

type h2specTest struct {
	desc      string
	cliServer bool
	fifoSize  int // KiB; defaults to 16
}

var genericTests = []h2specTest{
	{desc: "generic/1/1"},
	{desc: "generic/2/1"},
	{desc: "generic/2/2"},
	{desc: "generic/2/3"},
	{desc: "generic/2/4"},
	{desc: "generic/2/5"},
	{desc: "generic/3.1/1", cliServer: true},
	{desc: "generic/3.1/2", cliServer: true},
	{desc: "generic/3.1/3", cliServer: true},
	{desc: "generic/3.2/1"},
	{desc: "generic/3.2/2"},
	{desc: "generic/3.2/3"},
	// generic/3.3/* PRIORITY is deprecated
	{desc: "generic/3.4/1", cliServer: true},
	{desc: "generic/3.5/1"},
	{desc: "generic/3.7/1"},
	{desc: "generic/3.8/1"},
	{desc: "generic/3.9/1"},
	{desc: "generic/3.9/2"},
	{desc: "generic/3.10/1", cliServer: true},
	{desc: "generic/3.10/2", cliServer: true},
	{desc: "generic/4/1"},
	// HEAD method not supported
	// {desc: "generic/4/2"},
	{desc: "generic/4/3", cliServer: true},
	{desc: "generic/4/4", cliServer: true},
	{desc: "generic/5/1"},
	{desc: "generic/5/2"},
	{desc: "generic/5/3"},
	{desc: "generic/5/4"},
	{desc: "generic/5/5"},
	{desc: "generic/5/6"},
	{desc: "generic/5/7"},
	{desc: "generic/5/8"},
	{desc: "generic/5/9"},
	{desc: "generic/5/10"},
	{desc: "generic/5/11"},
	{desc: "generic/5/12"},
	{desc: "generic/5/13"},
	{desc: "generic/5/14"},
	{desc: "generic/5/15"},
}

var hpackTests = []h2specTest{
	{desc: "hpack/2.3.3/1"},
	{desc: "hpack/4.2/1"},
	{desc: "hpack/5.2/1"},
	{desc: "hpack/5.2/2"},
	{desc: "hpack/5.2/3"},
	{desc: "hpack/6.1/1"},
	{desc: "hpack/6.3/1"},
}

var http2Tests = []h2specTest{
	{desc: "http2/3.5/1"},
	{desc: "http2/3.5/2"},
	{desc: "http2/4.1/1"},
	{desc: "http2/4.1/2"},
	{desc: "http2/4.1/3"},
	// The initial stream window must fit a 16 KiB DATA frame after reserving room for headers.
	{desc: "http2/4.2/1", cliServer: true, fifoSize: 64},
	{desc: "http2/4.2/2"},
	{desc: "http2/4.2/3"},
	{desc: "http2/4.3/1"},
	{desc: "http2/4.3/2"},
	{desc: "http2/4.3/3"},
	{desc: "http2/5.1.1/1"},
	{desc: "http2/5.1.1/2"},
	{desc: "http2/5.1.2/1"},
	{desc: "http2/5.1/1"},
	{desc: "http2/5.1/2"},
	{desc: "http2/5.1/3"},
	{desc: "http2/5.1/4"},
	{desc: "http2/5.1/5"},
	{desc: "http2/5.1/6"},
	{desc: "http2/5.1/7"},
	{desc: "http2/5.1/8"},
	{desc: "http2/5.1/9"},
	{desc: "http2/5.1/10"},
	{desc: "http2/5.1/11"},
	{desc: "http2/5.1/12"},
	{desc: "http2/5.1/13"},
	// http2/5.3.1/* PRIORITY is deprecated
	{desc: "http2/5.4.1/1"},
	{desc: "http2/5.4.1/2"},
	{desc: "http2/5.5/1"},
	{desc: "http2/5.5/2"},
	{desc: "http2/6.1/1"},
	{desc: "http2/6.1/2"},
	{desc: "http2/6.1/3"},
	{desc: "http2/6.2/1"},
	{desc: "http2/6.2/2"},
	{desc: "http2/6.2/3"},
	{desc: "http2/6.2/4"},
	// http2/6.3/* PRIORITY is deprecated
	{desc: "http2/6.4/1"},
	{desc: "http2/6.4/2"},
	{desc: "http2/6.4/3"},
	{desc: "http2/6.5.2/1"},
	{desc: "http2/6.5.2/2"},
	{desc: "http2/6.5.2/3"},
	{desc: "http2/6.5.2/4"},
	{desc: "http2/6.5.2/5"},
	{desc: "http2/6.5.3/1"},
	{desc: "http2/6.5.3/2"},
	{desc: "http2/6.5/1"},
	{desc: "http2/6.5/2"},
	{desc: "http2/6.5/3"},
	{desc: "http2/6.7/1"},
	{desc: "http2/6.7/2"},
	{desc: "http2/6.7/3"},
	{desc: "http2/6.7/4"},
	{desc: "http2/6.8/1"},
	{desc: "http2/6.9.1/1"},
	{desc: "http2/6.9.1/2"},
	{desc: "http2/6.9.1/3", cliServer: true},
	{desc: "http2/6.9.2/1"},
	{desc: "http2/6.9.2/2"},
	{desc: "http2/6.9.2/3"},
	{desc: "http2/6.9/1"},
	{desc: "http2/6.9/2", cliServer: true},
	{desc: "http2/6.9/3"},
	{desc: "http2/6.10/1"},
	{desc: "http2/6.10/2"},
	{desc: "http2/6.10/3"},
	{desc: "http2/6.10/4"},
	{desc: "http2/6.10/5"},
	{desc: "http2/6.10/6"},
	{desc: "http2/7/1"},
	{desc: "http2/7/2", cliServer: true},
	{desc: "http2/8.1.2.1/1"},
	{desc: "http2/8.1.2.1/2"},
	{desc: "http2/8.1.2.1/3"},
	{desc: "http2/8.1.2.1/4"},
	{desc: "http2/8.1.2.2/1"},
	{desc: "http2/8.1.2.2/2"},
	{desc: "http2/8.1.2.3/1"},
	{desc: "http2/8.1.2.3/2"},
	{desc: "http2/8.1.2.3/3"},
	{desc: "http2/8.1.2.3/4"},
	{desc: "http2/8.1.2.3/5"},
	{desc: "http2/8.1.2.3/6"},
	{desc: "http2/8.1.2.3/7"},
	{desc: "http2/8.1.2.6/1"},
	{desc: "http2/8.1.2.6/2"},
	{desc: "http2/8.1.2/1"},
	{desc: "http2/8.1/1"},
	{desc: "http2/8.2/1"},
}

var extrasTests = []h2specTest{
	{desc: "extras/1/1"},
	{desc: "extras/1/2"},
	{desc: "extras/4/1"},
	{desc: "extras/5/1"},
}

var _ = describeH2SpecSuite("H2SpecSuite", http2Tests, http2.Spec)
var _ = describeH2SpecSuite("H2SpecSuiteGeneric", genericTests, generic.Spec)
var _ = describeH2SpecSuite("H2SpecSuiteHPACK", hpackTests, hpack.Spec)
var _ = describeH2SpecSuite("H2SpecSuiteExtras", extrasTests, h2spec_extras.Spec)

func describeH2SpecSuite(name string, tests []h2specTest, newTestGroup func() *spec.TestGroup) bool {
	return Describe(name, Ordered, ContinueOnFailure, Label("HTTP", "HTTP2", "H2Spec"), func() {
		var s Http2Suite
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

		for _, test := range tests {
			testName := "http2_test.go/h2spec_" + strings.ReplaceAll(test.desc, "/", "_")
			It(testName, func(ctx SpecContext) {
				Log("[* TEST BEGIN]: " + testName)
				vpp := s.Containers.Vpp.VppInstance
				serverAddress := s.VppAddr()
				path := "/test1"
				fifoSize := test.fifoSize
				if fifoSize == 0 {
					fifoSize = 16
				}
				if test.cliServer {
					Log(vpp.Vppctl(fmt.Sprintf("http cli server fifo-size %d uri https://%s:%s", fifoSize, serverAddress, s.Ports.Port1)))
					path = "/echo"
				} else {
					Log(vpp.Vppctl(fmt.Sprintf("http static server uri tls://%s/%s url-handlers debug 2 fifo-size %dk", serverAddress, s.Ports.Port1, fifoSize)))
					Log(vpp.Vppctl("test-url-handler enable"))
				}
				conf := &config.Config{
					Host:         serverAddress,
					Port:         s.Ports.Port1AsInt,
					Path:         path,
					Timeout:      time.Second * 5,
					MaxHeaderLen: 4096,
					TLS:          true,
					Insecure:     true,
					Sections:     []string{test.desc},
					Verbose:      true,
				}
				// capture h2spec output so it will be in log
				oldStdout := os.Stdout
				r, w, _ := os.Pipe()
				os.Stdout = w

				tg := newTestGroup()
				tg.Test(conf)

				oChan := make(chan string)
				go func() {
					var buf bytes.Buffer
					io.Copy(&buf, r)
					oChan <- buf.String()
				}()

				// restore to normal state
				w.Close()
				os.Stdout = oldStdout
				o := <-oChan
				Log(o)
				AssertEqual(0, tg.FailedCount)
			}, SpecTimeout(TestTimeout))
		}
	})
}

func serveH2SpecClientCase(ctx context.Context, listener net.Listener, tlsConfig *tls.Config, conf *config.Config, tc *spec.ClientTestCase, result chan<- error) {
	socket, err := listener.Accept()
	if err != nil {
		result <- fmt.Errorf("accept h2spec client: %w", err)
		return
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()

	peer := tls.Server(socket, tlsConfig)
	defer peer.Close()
	conn, err := spec.Accept(conf, peer)
	if err != nil {
		result <- fmt.Errorf("initialize h2spec connection: %w", err)
		return
	}

	start := time.Now()
	if err := socket.SetDeadline(start.Add(conf.Timeout)); err != nil {
		result <- fmt.Errorf("set h2spec connection deadline: %w", err)
		return
	}
	verdict := tc.Run(conf, conn)
	spec.NewClientTestResult(tc, verdict, time.Since(start)).Print()

	if conn.Closed {
		result <- verdict
		return
	}
	// Give VPP a chance to close after GOAWAY while the test tears down VPP.
	conn.SetDeadline(time.Now().Add(time.Second))
	goAwayErr := conn.WriteGoAway(0, xhttp2.ErrCodeNo, nil)
	result <- verdict
	if goAwayErr == nil {
		io.Copy(io.Discard, peer)
	}
}

var _ = Describe("H2SpecClientSuite", Ordered, Serial, Label("HTTP", "HTTP2", "H2Spec", "H2SpecClient"), func() {
	var s Http2Suite
	var conf config.Config
	var tlsConfig *tls.Config
	var cleanupPeer func()
	cases := make(map[string]*spec.ClientTestCase)
	BeforeAll(func() {
		s.SetupSuite()
		conf = config.Config{
			Timeout:      20 * time.Second,
			MaxHeaderLen: 4096,
			TLS:          true,
			CertFile:     "resources/cert/localhost.crt",
			CertKeyFile:  "resources/cert/localhost.key",
			Verbose:      true,
		}
		var err error
		tlsConfig, err = conf.TLSConfig()
		AssertNil(err)

		upstreamCases := make(map[int]*spec.ClientTestCase)
		h2specClient.Spec().ClientTestCases(upstreamCases, &conf, 0)
		for _, tc := range upstreamCases {
			cases[fmt.Sprintf("%s/%d", tc.Parent.ID(), tc.Seq)] = tc
		}
	})
	BeforeEach(func() {
		s.SetupTest()
	})
	AfterAll(func() {
		s.TeardownSuite()
	})
	AfterEach(func() {
		if cleanupPeer != nil {
			defer cleanupPeer()
			cleanupPeer = nil
		}
		s.TeardownTest()
	})

	testCases := []struct {
		desc            string
		clientExtraArgs string
	}{
		// some tests are testing error conditions after request is completed so in this run http client with repeat
		{desc: "client/1/1"},
		{desc: "client/4.1/1"},
		{desc: "client/4.1/2"},
		{desc: "client/4.1/3"},
		// Leave room for a 16 KiB DATA frame and keep a second stream open
		// while h2spec checks the PING ACK after the first response ends.
		{desc: "client/4.2/1", clientExtraArgs: "fifo-size 64k streams 2 repeat 2 "},
		{desc: "client/4.2/2"},
		{desc: "client/4.2/3"},
		{desc: "client/4.3/1"},
		{desc: "client/5.1/1"},
		{desc: "client/5.1/2"},
		{desc: "client/5.1/3"},
		{desc: "client/5.1/4"},
		{desc: "client/5.1/5"},
		{desc: "client/5.1/6"},
		{desc: "client/5.1/7"},
		{desc: "client/5.1/8"},
		{desc: "client/5.1/9", clientExtraArgs: "repeat 2 "},
		{desc: "client/5.1/10", clientExtraArgs: "repeat 2 "},
		{desc: "client/5.1.1/1"},
		{desc: "client/5.4.1/1"},
		{desc: "client/5.4.1/2"},
		{desc: "client/5.5/1"},
		{desc: "client/6.1/1"},
		{desc: "client/6.1/2"},
		{desc: "client/6.1/3"},
		{desc: "client/6.2/1"},
		{desc: "client/6.2/2"},
		{desc: "client/6.2/3"},
		// PRIORITY is deprecated
		//{desc: "client/6.3/1"},
		//{desc: "client/6.3/2"},
		{desc: "client/6.4/1"},
		{desc: "client/6.4/2"},
		{desc: "client/6.4/3", clientExtraArgs: "repeat 2 "},
		{desc: "client/6.5/1"},
		{desc: "client/6.5/2"},
		{desc: "client/6.5/3"},
		{desc: "client/6.5.2/1"},
		{desc: "client/6.5.2/2"},
		{desc: "client/6.5.2/3"},
		{desc: "client/6.5.2/4"},
		{desc: "client/6.5.3/1"},
		{desc: "client/6.7/1"},
		{desc: "client/6.7/2"},
		{desc: "client/6.7/3"},
		{desc: "client/6.7/4"},
		{desc: "client/6.8/1"},
		{desc: "client/6.9/1"},
		{desc: "client/6.9/2"},
		{desc: "client/6.9/3"},
		{desc: "client/6.9.1/1"},
		{desc: "client/6.9.1/2"},
		{desc: "client/6.10/1", clientExtraArgs: "repeat 2 "},
		{desc: "client/6.10/2"},
		{desc: "client/6.10/3"},
		{desc: "client/6.10/4", clientExtraArgs: "repeat 2 "},
		{desc: "client/6.10/5", clientExtraArgs: "repeat 2 "},
		{desc: "client/6.10/6"},
	}

	for _, test := range testCases {
		test := test
		testName := "http2_test.go/h2spec_" + strings.ReplaceAll(test.desc, "/", "_")
		It(testName, func(ctx SpecContext) {
			Log("[* TEST BEGIN]: " + testName)
			tc := cases[test.desc]
			AssertNotNil(tc, "h2spec case %s", test.desc)

			oldStdout := os.Stdout
			r, w, err := os.Pipe()
			AssertNil(err)
			os.Stdout = w
			oChan := make(chan string)
			go func() {
				var buf bytes.Buffer
				io.Copy(&buf, r)
				oChan <- buf.String()
			}()
			finishOutput := func() {
				defer r.Close()
				os.Stdout = oldStdout
				w.Close()
				Log(<-oChan)
			}
			cleanupPeer = finishOutput

			listener, err := net.Listen("tcp4", net.JoinHostPort(s.HostAddr(), "0"))
			AssertNil(err)
			// The peer can drain its connection during VPP teardown in AfterEach.
			peerCtx, stopPeer := context.WithCancel(context.WithoutCancel(ctx))
			result := make(chan error, 1)
			done := make(chan struct{})
			cleanupPeer = func() {
				defer finishOutput()
				listener.Close()
				stopPeer()
				<-done
			}
			go func() {
				defer close(done)
				serveH2SpecClientCase(peerCtx, listener, tlsConfig, &conf, tc, result)
			}()

			caseURI := fmt.Sprintf("https://%s/", listener.Addr())
			cmd := fmt.Sprintf("http client timeout 5 %s uri %s", test.clientExtraArgs, caseURI)
			output := s.Containers.Vpp.VppInstance.Vppctl(cmd)
			Log(output)

			resultCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			select {
			case verdict := <-result:
				AssertNil(verdict, "h2spec case %s at %s\nVPP client output\n%s", test.desc, caseURI, output)
			case <-resultCtx.Done():
				Fail(fmt.Sprintf("waiting for h2spec case %s at %s (%v)\nVPP client output\n%s", test.desc, caseURI, resultCtx.Err(), output))
			}

		}, SpecTimeout(TestTimeout))
	}
})
