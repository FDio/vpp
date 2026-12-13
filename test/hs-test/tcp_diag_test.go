package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/gomega"
)

var tcpEstablishedSessionRE = regexp.MustCompile(`(?m)^\[(\d+):(\d+)\]\[T\]\s+\S+->\S+\s+ESTABLISHED\b`)

func init() {
	RegisterVethsSuite("VethsSuiteTcpDiag", TcpConfigDiagTest, TcpListenerDiagTest, TcpSessionIndexDiagTest,
		TcpSrcAddressDiagTest, TcpNoListenerResetTraceTest, TcpEstablishedTraceTest,
		TcpOutputTraceDiagTest)
	RegisterVethStartupTests(TcpCubicStartupConfigDiagTest, TcpSynSentTimeoutTest)
}

func waitForTcpDiagOutput(vpp *VppInstance, command string, patterns ...string) string {
	var o string

	for range 20 {
		o = vpp.Vppctl(command)
		matched := true
		for _, pattern := range patterns {
			if !strings.Contains(o, pattern) {
				matched = false
				break
			}
		}
		if matched {
			return o
		}
		time.Sleep(200 * time.Millisecond)
	}

	return o
}

func waitForTcpEstablishedSession(vpp *VppInstance) (string, string, string) {
	var o string

	for range 20 {
		o = vpp.Vppctl("show session verbose 2 proto tcp")
		match := tcpEstablishedSessionRE.FindStringSubmatch(o)
		if match != nil {
			return o, match[1], match[2]
		}
		time.Sleep(100 * time.Millisecond)
	}

	return o, "", ""
}

func TcpConfigDiagTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance

	config := serverVpp.Vppctl("show tcp config")
	Log(config)
	AssertContains(config, "tcp config")
	AssertContains(config, "max rx fifo size:")
	AssertContains(config, "congestion control algorithm:")
	AssertContains(config, "checksum offload:")
	AssertContains(config, "dsack: enabled")
	AssertContains(config, "byte tracker: disabled")
	AssertContains(config, "initial cwnd multiplier: 0")

	AssertContains(serverVpp.Vppctl("set tcp byte-tracker enable"), "enabled")
	AssertContains(serverVpp.Vppctl("show tcp config"), "byte tracker: enabled")
	AssertContains(serverVpp.Vppctl("set tcp byte-tracker disable"), "disabled")
	AssertContains(serverVpp.Vppctl("show tcp config"), "byte tracker: disabled")
	AssertContains(serverVpp.Vppctl("set tcp csum-offload disable"), "disabled")
	AssertContains(serverVpp.Vppctl("show tcp config"), "checksum offload: disabled")
	AssertContains(serverVpp.Vppctl("set tcp csum-offload enable"), "enabled")
	AssertContains(serverVpp.Vppctl("show tcp config"), "checksum offload: enabled")
	AssertContains(serverVpp.Vppctl("set tcp dsack disable"), "disabled")
	AssertContains(serverVpp.Vppctl("show tcp config"), "dsack: disabled")
	AssertContains(serverVpp.Vppctl("set tcp dsack enable"), "enabled")
	AssertContains(serverVpp.Vppctl("show tcp config"), "dsack: enabled")
	AssertContains(serverVpp.Vppctl("set tcp mtu 9000"), "TCP default mtu: 9000")
	AssertContains(serverVpp.Vppctl("show tcp config"), "default mtu: 9000")
	AssertContains(serverVpp.Vppctl("set tcp mtu 1280"), "TCP default mtu: 1280")
	AssertContains(serverVpp.Vppctl("show tcp config"), "default mtu: 1280")
	AssertContains(serverVpp.Vppctl("set tcp mtu 1500"), "TCP default mtu: 1500")
	AssertContains(serverVpp.Vppctl("show tcp config"), "default mtu: 1500")
	AssertContains(serverVpp.Vppctl("set tcp initial-cwnd-multiplier 7"),
		"TCP initial cwnd multiplier for new connections: 7")
	AssertContains(serverVpp.Vppctl("show tcp config"), "initial cwnd multiplier: 7")
	AssertContains(serverVpp.Vppctl("set tcp initial-cwnd-multiplier 65536"),
		"initial cwnd multiplier must not exceed 65535")
	AssertContains(serverVpp.Vppctl("show tcp config"), "initial cwnd multiplier: 7")
	AssertContains(serverVpp.Vppctl("set tcp initial-cwnd-multiplier 0"),
		"TCP initial cwnd multiplier for new connections: 0")
	AssertContains(serverVpp.Vppctl("show tcp config"), "initial cwnd multiplier: 0")

	punt := serverVpp.Vppctl("show tcp punt")
	Log(punt)
	AssertContains(punt, "IPv4 TCP punt:")
	AssertContains(punt, "IPv6 TCP punt:")

	serverVpp.Vppctl("clear tcp stats")
	stats := serverVpp.Vppctl("show tcp stats")
	Log(stats)
	AssertContains(stats, "Thread 0:")
}

func TcpListenerDiagTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	serverVpp.Vppctl("vperf server fifo-size 64k uri tcp://%s/%s", serverAddress, s.Ports.Port1)

	listeners := serverVpp.Vppctl("show session listeners tcp")
	Log(listeners)
	AssertContains(listeners, "Listener")
	AssertContains(listeners, "vperf")
	AssertContains(listeners, s.Ports.Port1)

	listenerDetail := serverVpp.Vppctl("show session verbose 2 proto tcp state listening")
	Log(listenerDetail)
	AssertContains(listenerDetail, "LISTEN")
	AssertContains(listenerDetail, "cong_algo:")
	AssertContains(listenerDetail, "snd_mss:")
}

func TcpSessionIndexDiagTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	serverVpp.Vppctl("vperf server fifo-size 64k uri tcp://%s/%s", serverAddress, s.Ports.Port1)

	done := make(chan string, 1)
	go func() {
		done <- clientVpp.Vppctl("vperf client fifo-size 64k run-time 3 verbose uri tcp://%s/%s",
			serverAddress, s.Ports.Port1)
	}()

	sessions, thread, index := waitForTcpEstablishedSession(serverVpp)
	Log(sessions)
	AssertNotEmpty(thread, "expected established TCP session thread")
	AssertNotEmpty(index, "expected established TCP session index")

	sessionDetail := serverVpp.Vppctl("show session verbose 2 thread %s index %s", thread, index)
	Log(sessionDetail)
	AssertContains(sessionDetail, "ESTABLISHED")
	AssertContains(sessionDetail, "cong:")
	AssertContains(sessionDetail, "stats:")
	AssertContains(sessionDetail, "session: state: ready")

	o := <-done
	Log(o)
	AssertNotContains(o, "failed")
}

func TcpSrcAddressDiagTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	sourceAddressWithPrefix, err := s.Ip4AddrAllocator.NewIp4InterfaceAddress(
		s.Interfaces.Client.NetworkNumber)
	AssertNil(err)
	sourceAddress := strings.Split(sourceAddressWithPrefix, "/")[0]

	o := clientVpp.Vppctl("tcp src-address %s", sourceAddress)
	Log(o)
	AssertNotContains(o, "error")

	serverVpp.Vppctl("vperf server fifo-size 64k uri tcp://%s/%s", serverAddress, s.Ports.Port1)

	done := make(chan string, 1)
	go func() {
		done <- clientVpp.Vppctl("vperf client fifo-size 64k run-time 3 verbose uri tcp://%s/%s",
			serverAddress, s.Ports.Port1)
	}()

	sessions := waitForTcpDiagOutput(serverVpp, "show session verbose 2 proto tcp",
		sourceAddress, "ESTABLISHED")
	Log(sessions)
	AssertContains(sessions, "ESTABLISHED")
	AssertContains(sessions, sourceAddress)

	o = <-done
	Log(o)
	AssertNotContains(o, "failed")
}

func TcpNoListenerResetTraceTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	serverVpp.Vppctl("trace add af-packet-input 10")

	o := clientVpp.Vppctl("vperf client fifo-size 64k bytes 1 echo-bytes test-bytes "+
		"verbose test-timeout 3 uri tcp://%s/%s", serverAddress, s.Ports.Port1)
	Log(o)
	AssertContains(o, "failed")

	trace := serverVpp.Vppctl("show trace")
	Log(trace)
	AssertContains(trace, "tcp4-input")
	AssertContains(trace, "tcp4-reset")
	AssertContains(trace, "RST")

	serverCounters := serverVpp.GetNodeCounters()
	clientCounters := clientVpp.GetNodeCounters()
	Log("Server counters: %+v", serverCounters)
	Log("Client counters: %+v", clientCounters)
	Expect(serverCounters).To(ContainElement(And(
		HaveField("Node", "tcp4-input"), HaveField("Name", "no_listener"),
	)))
	Expect(serverCounters).To(ContainElement(HaveField("Name", "rst_sent")))
	Expect(clientCounters).To(ContainElement(HaveField("Name", "rst_rcvd")))
}

func TcpEstablishedTraceTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	serverVpp.Vppctl("trace add af-packet-input 20")

	serverVpp.Vppctl("vperf server fifo-size 64k uri tcp://%s/%s", serverAddress, s.Ports.Port1)
	o := clientVpp.Vppctl("vperf client fifo-size 64k bytes 4k echo-bytes test-bytes "+
		"verbose test-timeout 5 uri tcp://%s/%s", serverAddress, s.Ports.Port1)
	Log(o)
	AssertNotContains(o, "failed")
	AssertContains(o, "4096 bytes")

	serverTrace := serverVpp.Vppctl("show trace")
	Log(serverTrace)
	AssertContains(serverTrace, "tcp4-established")
	AssertContains(serverTrace, "state ESTABLISHED")

	serverCounters := serverVpp.GetNodeCounters()
	clientCounters := clientVpp.GetNodeCounters()
	Log("Server counters: %+v", serverCounters)
	Log("Client counters: %+v", clientCounters)
	Expect(serverCounters).To(ContainElement(HaveField("Node", "tcp4-established")))
	Expect(serverCounters).To(ContainElement(And(
		HaveField("Node", HavePrefix("tcp4-")), HaveField("Name", "enqueued"),
	)))
	Expect(clientCounters).To(ContainElement(And(
		HaveField("Node", "tcp4-output"), HaveField("Name", "pkts_sent"),
	)))
}

func TcpOutputTraceDiagTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	clientVpp.Vppctl("trace add session-queue 20")

	serverVpp.Vppctl("vperf server fifo-size 64k uri tcp://%s/%s", serverAddress, s.Ports.Port1)
	o := clientVpp.Vppctl("vperf client fifo-size 64k bytes 4k echo-bytes test-bytes "+
		"verbose test-timeout 5 uri tcp://%s/%s", serverAddress, s.Ports.Port1)
	Log(o)
	AssertNotContains(o, "failed")
	AssertContains(o, "4096 bytes")

	clientTrace := clientVpp.Vppctl("show trace")
	Log(clientTrace)
	AssertContains(clientTrace, "tcp4-output")
	AssertContains(clientTrace, "state ESTABLISHED")
	AssertContains(clientTrace, "TCP:")
}

func TcpCubicStartupConfigDiagTest(s *VethsSuite) {
	var tcpConfig Stanza
	tcpConfig.NewStanza("tcp").
		Append("cc-algo cubic").
		Append("no-dsack").
		Append("byte-tracker").
		Append("syn-sent-time 500").
		NewStanza("cubic").
		Append("no-fast-convergence").
		Append("no-hystart").
		Append("no-hystart-css").
		Append("ssthresh 12345").
		Close().
		Close()

	Log("Generated TCP startup config:")
	Log(tcpConfig.ToString())

	s.SetupTest(tcpConfig)

	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString()

	config := serverVpp.Vppctl("show tcp config")
	Log(config)
	AssertContains(config, "congestion control algorithm: cubic")
	AssertContains(config, "dsack: disabled")
	AssertContains(config, "byte tracker: enabled")
	AssertContains(config, "syn_sent time: 120 sec")

	serverVpp.Vppctl("vperf server fifo-size 64k uri tcp://%s/%s", serverAddress, s.Ports.Port1)
	listenerDetail := serverVpp.Vppctl("show session verbose 2 proto tcp state listening")
	Log(listenerDetail)
	AssertContains(listenerDetail, "cong_algo: cubic")

	done := make(chan string, 1)
	go func() {
		done <- clientVpp.Vppctl("vperf client fifo-size 64k run-time 2 verbose uri tcp://%s/%s",
			serverAddress, s.Ports.Port1)
	}()

	command := fmt.Sprintf("show session verbose 2 proto tcp state ready lcl %s:%s",
		serverAddress, s.Ports.Port1)
	sessionDetail := waitForTcpDiagOutput(serverVpp, command, "ESTABLISHED")
	Log(sessionDetail)
	AssertContains(sessionDetail, "ESTABLISHED", "expected the server control connection to establish")
	AssertContains(sessionDetail, "algo cubic")
	AssertContains(sessionDetail, "ssthresh 12345")
	AssertContains(sessionDetail, "Byte tracker")
	AssertContains(sessionDetail, "bt:")
	AssertContains(sessionDetail, "samples active")

	o := <-done
	Log(o)
	AssertNotContains(o, "failed")
}

// Timeout shorter than the initial syn retransmits must not expire at the first
// retransmit. Connects to an address nobody owns, so syns are never answered.
func TcpSynSentTimeoutTest(s *VethsSuite) {
	var tcpConfig Stanza
	tcpConfig.NewStanza("tcp").
		Append("syn-sent-time 3").
		Close()
	s.SetupTest(tcpConfig)

	clientVpp := s.Containers.ClientVpp.VppInstance
	octets := strings.Split(s.Interfaces.Server.Ip4AddressString(), ".")
	octets[3] = "250"
	unreachable := strings.Join(octets, ".")

	start := time.Now()
	o := clientVpp.Vppctl("vperf client syn-timeout 13 uri tcp://%s/%s", unreachable,
		s.Ports.Port1)
	elapsed := time.Since(start)
	Log(o)
	Log("connect to %s failed after %v", unreachable, elapsed)
	AssertContains(o, "failed")
	AssertGreaterEqual(elapsed.Seconds(), 2.5)
	AssertLessThan(elapsed.Seconds(), 4.5)
}
