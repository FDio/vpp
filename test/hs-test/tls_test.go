package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	. "fd.io/hs-test/infra"
	. "github.com/onsi/gomega"
)

type tlsTestEngine struct {
	cliArg string
}

var (
	tlsEnginePicotls = tlsTestEngine{cliArg: "tls-engine 2"}
)

func init() {
	RegisterTlsSuite("TlsSuiteAlpn", TlsAlpMatchTest, TlsAlpnOverlapMatchTest,
		TlsAlpnServerPriorityMatchTest, TlsAlpnMismatchTest, TlsAlpnEmptyServerListTest,
		TlsAlpnEmptyClientListTest, TlsPicotlsAlpnEmptyServerListTest, TlsPicotlsAlpnEmptyClientListTest)
	RegisterTlsSuite("TlsSuiteDtls", TlsDtlsPeerCertTest, TlsDtlsAlpnTest, TlsDtlsVerifyPeerTest,
		TlsDtlsHostnameTest, TlsDtlsCloseQueuedTest, TlsDtlsServerHandshakeFailTest,
		TlsDtlsAsyncCertFailTest, TlsDtlsHandshakeFailTest, TlsDtlsDetachPendingTest,
		TlsDtlsLostFlightTest, TlsDtlsPeerCloseTest)
	RegisterTlsSuite("TlsSuiteCert", TlsCrlRejectThenAllowTest, TlsPeerCertCloseTest, TlsIpSanTest,
		TlsServerNameTest, TlsCertChainTest, TlsCertKeyMismatchTest, TlsAsyncCertTest)
	RegisterTlsTapTests(TlsFinDrainTest, Tls12PeerCloseNotifyTest, Tls13PeerCloseNotifyTest, TlsHandshakeFailAlertTest,
		TlsHandshakeFailAlertAtAcceptTest, Tls12ShutdownRxTest, Tls13ShutdownRxTest, TlsAsyncCertLateReplyTest, TlsDtlsIdleHandshakeTest)
	RegisterVethStartupTests(TlsUseTestCertInCaTest, TlsHandshakeTxFifoFullTest)
	RegisterTlsMWTests(TlsDtlsMigrateMWTest)
}

// The server's flight, with a certificate larger than tls's fifos, fills the tcp tx fifo. The
// handshake waits for tcp to drain the fifo and completes, instead of spinning on the full fifo or
// stalling until the client gives up
func TlsHandshakeTxFifoFullTest(s *VethsSuite) {
	var tlsConfig Stanza
	tlsConfig.NewStanza("tls").Append("fifo-size 4k").Close()
	s.SetupTest(tlsConfig)

	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverIP := s.Interfaces.Server.Ip4AddressString()
	uri := "tls://" + JoinHostPort(serverIP, s.Ports.Port1)
	var names []string
	for i := 0; i < 400; i++ {
		names = append(names, fmt.Sprintf("host-%03d.peer.example.test", i))
	}
	a := s.CreateTlsTestArtifacts("tls-hs-tx-fifo-full", names[0], []net.IP{net.ParseIP(serverIP)}, names,
		s.Containers.ServerVpp, s.Containers.ClientVpp)

	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	AssertContains(o, "server started")
	o = clientVpp.Vppctl("test tls client uri " + uri)
	Log(o)
	AssertNotContains(o, "timeout")
	AssertContains(o, "TLS version:")
}

// The ca store honors the tls startup config, which is parsed after the engines init
func TlsUseTestCertInCaTest(s *VethsSuite) {
	var tlsConfig Stanza
	tlsConfig.NewStanza("tls").Append("use-test-cert-in-ca").Close()
	s.SetupTest(tlsConfig)

	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "tls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	// without a ca-cert, the client verifies the server's test certificate with the default store
	o := clientVpp.Vppctl("test tls client verify peer uri " + uri)
	Log(o)
	AssertNotContains(o, "connect error")
	AssertContains(o, "TLS version:")
}

func TlsIpSanTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverIP := s.Interfaces.Server.Ip4AddressString()
	uri := "tls://" + JoinHostPort(serverIP, s.Ports.Port1)
	dnsName := "peer.example.test"
	a := s.CreateTlsTestArtifacts("tls-ip-san", dnsName,
		[]net.IP{net.ParseIP(serverIP), net.ParseIP("2001:db8::10")}, []string{dnsName},
		s.Containers.ServerVpp, s.Containers.ClientVpp)

	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	AssertContains(o, "server started")
	client := "test tls client verify hostname ca-cert " + a.CaCert + " uri " + uri + " hostname "
	for _, hostname := range []string{serverIP, "2001:0db8:0:0:0:0:0:10", dnsName} {
		o = clientVpp.Vppctl(client + hostname)
		AssertContains(o, "TLS version:")
	}
	for _, hostname := range []string{"192.0.2.20", "2001:db8::20"} {
		o = clientVpp.Vppctl(client + hostname)
		AssertContains(o, "connect error failed tls handshake")
	}
}

// The server sends the intermediate CA that follows the leaf in its cert/key pair, so a client
// that only trusts the root can verify it
func TlsCertChainTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverIP := s.Interfaces.Server.Ip4AddressString()
	uri := "tls://" + JoinHostPort(serverIP, s.Ports.Port1)
	a := s.CreateTlsChainTestArtifacts("tls-chain", serverIP, s.Containers.ServerVpp, s.Containers.ClientVpp)

	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	AssertContains(o, "server started")
	o = clientVpp.Vppctl("test tls client verify peer ca-cert " + a.CaCert + " uri " + uri)
	Log(o)
	AssertNotContains(o, "connect error")
	AssertContains(o, "TLS version:")
}

// A listener whose key doesn't match its certificate fails to start
func TlsCertKeyMismatchTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	serverIP := s.Interfaces.Server.Ip4AddressString()
	uri := "tls://" + JoinHostPort(serverIP, s.Ports.Port1)
	a := s.CreateTlsChainTestArtifacts("tls-key-mismatch", serverIP, s.Containers.ServerVpp)

	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.MismatchedKey + " uri " + uri)
	Log(o)
	AssertNotContains(o, "server started")
}

// DTLS must retransmit lost handshake flights once their retransmit timers expire
func TlsDtlsLostFlightTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	dropRoute := " " + s.Interfaces.Client.Ip4AddressString() + "/32 via drop"

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	// Lose the first flights. Openssl retransmits them a second after sending them
	AssertEmpty(serverVpp.Vppctl("ip route add" + dropRoute))
	go func() {
		time.Sleep(500 * time.Millisecond)
		serverVpp.Vppctl("ip route del" + dropRoute)
	}()
	o := clientVpp.Vppctl("test tls client uri " + uri)
	Log(o)
	AssertContains(o, "ALPN selected")
	AssertNotContains(o, "timeout")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 1")
}

// The client sends data and closes. Over udp, its close_notify is the server's only sign of the
// close, so the server must read the data, close and clean up its session.
func TlsDtlsPeerCloseTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	serverSessions := serverVpp.Vppctl("show session")
	o := clientVpp.Vppctl("test tls client uri " + uri + " send-bytes 4k")
	Log(o)
	AssertNotContains(o, "timeout")
	AssertNotContains(o, "connect error")
	Eventually(func() string {
		return serverVpp.Vppctl("show session")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(Equal(serverSessions), "server session not closed")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 1")
	AssertContains(o, "received bytes 4096")
}

// A dtls client that sets a hostname fails to verify the default self-signed server certificate.
// The failed handshake must not crash vpp when the client app detaches.
func TlsDtlsHandshakeFailTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	clientSessions := clientVpp.Vppctl("show session")
	o := clientVpp.Vppctl("test tls client hostname " + tlsTestServerName + " uri " + uri)
	Log(o)
	AssertContains(o, "connect error failed tls handshake")
	Eventually(func() string {
		return clientVpp.Vppctl("show session")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(Equal(clientSessions), "client session not closed")
	AssertContains(clientVpp.Vppctl("show version"), "vpp")
}

// A dtls client app that gives up on a handshake, here because the server's replies are dropped,
// must not leave its udp session behind when it detaches
func TlsDtlsDetachPendingTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	AssertEmpty(serverVpp.Vppctl("ip route add " + s.Interfaces.Client.Ip4AddressString() + "/32 via drop"))
	clientSessions := clientVpp.Vppctl("show session")
	o := clientVpp.Vppctl("test tls client uri " + uri)
	Log(o)
	AssertContains(o, "timeout")
	Eventually(func() string {
		return clientVpp.Vppctl("show session")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(Equal(clientSessions), "client session not closed")
}

func TlsServerNameTest(s *TlsSuite) {
	uri := "tls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	a := s.CreateTlsTestArtifacts("tls-server-name", tlsTestServerName, nil, []string{tlsTestServerName},
		s.Containers.ServerVpp, s.Containers.ClientVpp)
	tlsServerName(s.Containers.ServerVpp.VppInstance, s.Containers.ClientVpp.VppInstance, uri, a)
}

const tlsTestServerName = "sni.example.test"

// The server retrieves the server name the client sent as SNI
func tlsServerName(serverVpp, clientVpp *VppInstance, uri string, a TlsCrlTestArtifacts) {
	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	AssertContains(o, "server started")
	o = clientVpp.Vppctl("test tls client verify hostname ca-cert " + a.CaCert + " uri " + uri +
		" hostname " + tlsTestServerName)
	Log(o)
	AssertContains(o, "TLS version: 1.3")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 1")
	AssertContains(o, "server name "+tlsTestServerName)
}

// The client closes with its datagrams still queued. Dtls must send them, then close_notify, and
// free the session.
func TlsDtlsCloseQueuedTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	clientSessions := clientVpp.Vppctl("show session")
	o := clientVpp.Vppctl("test tls client uri " + uri + " send-bytes 4k")
	Log(o)
	AssertNotContains(o, "timeout")
	AssertNotContains(o, "connect error")
	Eventually(func() string {
		return clientVpp.Vppctl("show session")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(Equal(clientSessions), "client session not closed")
	Eventually(func() string {
		return serverVpp.Vppctl("show test tls server")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(MatchRegexp("received bytes [1-9]"), "server did not receive the data")
}

// A dtls server that shares no cipher with the client fails the handshake on the client's first
// flight. Nothing else arrives over udp, so the server must close its transport right away.
func TlsDtlsServerHandshakeFailTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverIp := s.Interfaces.Server.Ip4AddressString()
	uri := "dtls://" + JoinHostPort(serverIp, s.Ports.Port2)

	// The profile's only cipher needs an rsa certificate, the server's is ecdsa
	o := serverVpp.Vppctl("test tls server cert-type ecdsa uri dtls://" + JoinHostPort(serverIp, s.Ports.Port1))
	AssertContains(o, "server started")
	o = serverVpp.Vppctl("app crypto add tls-profile app test_tls_server cipher-list AES128-SHA")
	AssertContains(o, "profile 0")
	AssertContains(serverVpp.Vppctl("test tls server cert-type ecdsa profile-index 0 uri "+uri),
		"server started")
	serverSessions := serverVpp.Vppctl("show session")
	o = clientVpp.Vppctl("test tls client uri " + uri)
	Log(o)
	AssertNotContains(o, "ALPN selected")
	Eventually(func() string {
		return serverVpp.Vppctl("show session")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(Equal(serverSessions), "server session not closed")
}

// The handshake fails once it resumes with the cert the app provides. The server must close the
// session, as it does when the handshake fails without an async cert
func TlsDtlsAsyncCertFailTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverIp := s.Interfaces.Server.Ip4AddressString()
	uri := "dtls://" + JoinHostPort(serverIp, s.Ports.Port2)

	// The profile's only cipher needs an rsa certificate, the app provides an ecdsa one
	o := serverVpp.Vppctl("test tls server async-cert cert-type ecdsa uri dtls://" +
		JoinHostPort(serverIp, s.Ports.Port1))
	AssertContains(o, "server started")
	o = serverVpp.Vppctl("app crypto add tls-profile app test_tls_server cipher-list AES128-SHA")
	AssertContains(o, "profile 0")
	AssertContains(serverVpp.Vppctl("test tls server async-cert cert-type ecdsa profile-index 0 uri "+uri),
		"server started")
	serverSessions := serverVpp.Vppctl("show session")
	// Without a server name the listener can't ask the app for a cert
	o = clientVpp.Vppctl("test tls client uri " + uri + " hostname " + tlsTestServerName)
	Log(o)
	AssertNotContains(o, "ALPN selected")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "async cert requests 1")
	Eventually(func() string {
		return serverVpp.Vppctl("show session")
	}).WithTimeout(5*time.Second).WithPolling(500*time.Millisecond).
		Should(Equal(serverSessions), "server session not closed")
}

// A listener without a cert asks the app for one only once, and the handshake resumes with it
func TlsAsyncCertTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "tls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	a := s.CreateTlsTestArtifacts("tls-async-cert", tlsTestServerName, nil, []string{tlsTestServerName},
		s.Containers.ServerVpp, s.Containers.ClientVpp)

	o := serverVpp.Vppctl("test tls server async-cert cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	AssertContains(o, "server started")
	o = clientVpp.Vppctl("test tls client verify hostname ca-cert " + a.CaCert + " uri " + uri +
		" hostname " + tlsTestServerName)
	Log(o)
	AssertContains(o, "TLS version: 1.3")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 1")
	AssertContains(o, "async cert requests 1")
}

func TlsPeerCertCloseTest(s *TlsSuite) {
	uri := "tls://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	a := s.CreateTlsCrlTestArtifacts("tls-peer-cert", s.Interfaces.Server.Ip4AddressString(),
		s.Containers.ServerVpp, s.Containers.ClientVpp)
	tlsPeerCertClose(s.Containers.ServerVpp.VppInstance, s.Containers.ClientVpp.VppInstance, uri, a)
}

// Retrieve borrowed leaf and chain certificates in separate calls and in one call
// (leaf only for QUIC), then wait for connection teardown before reusing the pools.
func tlsPeerCertClose(serverVpp, clientVpp *VppInstance, uri string, a TlsCrlTestArtifacts) {
	isQuic := strings.HasPrefix(uri, "quic://")
	cleanupTimeout := 5 * time.Second
	if !isQuic {
		// TCP retains closed TLS sessions during its ten-second TIME_WAIT.
		cleanupTimeout = 15 * time.Second
	}

	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	Log(o)
	AssertContains(o, "server started")
	serverSessions := serverVpp.Vppctl("show session")
	clientSessions := clientVpp.Vppctl("show session")
	var checkQuicCleanup func()
	if isQuic {
		checkQuicCleanup = quicCleanupCheck(cleanupTimeout, clientVpp, serverVpp)
	}

	for range 2 {
		o = clientVpp.Vppctl("test tls client verify peer ca-cert " + a.CaCert + " get-peer-cert uri " + uri)
		Log(o)
		AssertContains(o, "Peer certificate lookup succeeded")
		AssertContains(o, "TLS version: 1.3")
		AssertNotContains(o, "timeout")
		AssertNotContains(o, "connect error")
		if checkQuicCleanup != nil {
			checkQuicCleanup()
		}

		Eventually(func() string {
			return clientVpp.Vppctl("show session")
		}).WithTimeout(cleanupTimeout).WithPolling(1*time.Second).
			Should(Equal(clientSessions), "client connection not cleaned up")
		Eventually(func() string {
			return serverVpp.Vppctl("show session")
		}).WithTimeout(cleanupTimeout).WithPolling(1*time.Second).
			Should(Equal(serverSessions), "server connection not cleaned up")
	}

	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 2")
}

// Dtls sessions provide the same attributes as tls ones, like the peer certificate
func TlsDtlsPeerCertTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	o := clientVpp.Vppctl("test tls client get-peer-cert uri " + uri)
	Log(o)
	AssertContains(o, "Peer certificate lookup succeeded")
	AssertContains(o, "Cipher:")
}

// Dtls clients offer the app's alpn protocols
func TlsDtlsAlpnTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server alpn-proto1 2 uri "+uri), "server started")
	o := clientVpp.Vppctl("test tls client alpn-proto1 2 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect error")
	AssertContains(o, "ALPN selected: h2")
}

// Dtls clients verify the server's certificate, which is self-signed by default
func TlsDtlsVerifyPeerTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	o := clientVpp.Vppctl("test tls client verify peer uri " + uri)
	Log(o)
	AssertContains(o, "connect error failed tls handshake")
	o = serverVpp.Vppctl("show test tls server")
	Log(o)
	AssertContains(o, "accepted connections 0")
}

// Dtls clients verify the server's hostname with the app's ca
func TlsDtlsHostnameTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	dnsName := "peer.example.test"
	a := s.CreateTlsTestArtifacts("dtls-hostname", dnsName, nil, []string{dnsName},
		s.Containers.ServerVpp, s.Containers.ClientVpp)

	o := serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri " + uri)
	AssertContains(o, "server started")
	client := "test tls client verify hostname ca-cert " + a.CaCert + " uri " + uri + " hostname "
	o = clientVpp.Vppctl(client + dnsName)
	Log(o)
	AssertNotContains(o, "connect error")
	AssertContains(o, "Cipher:")
	o = clientVpp.Vppctl(client + "other.example.test")
	Log(o)
	AssertContains(o, "connect error failed tls handshake")
}

// Dtls client handshakes complete when the server's replies land on a worker other than the
// one the client connected on, and the client's udp session migrates to that worker
func TlsDtlsMigrateMWTest(s *TlsSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	// Connects start on worker 0. Receive on worker 1 to force the migration
	for queue := range 2 {
		AssertEmpty(clientVpp.Vppctl("set interface rx-placement %s queue %d worker 1",
			s.Interfaces.Client.VppName(), queue))
	}
	uri := "dtls://" + JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)

	AssertContains(serverVpp.Vppctl("test tls server uri "+uri), "server started")
	cmd := "test tls client get-peer-cert uri " + uri
	// The first handshake also resolves neighbors, which can cost its ClientHello a retransmit
	o := clientVpp.Vppctl(cmd)
	Log(o)
	AssertContains(o, "Peer certificate lookup succeeded")
	// The server's first flight lands before the client accepts the migration. The client must
	// read it then, not when the server retransmits it a second later
	start := time.Now()
	o = clientVpp.Vppctl(cmd)
	elapsed := time.Since(start)
	Log(o)
	Log("handshake took %v", elapsed)
	AssertContains(o, "Peer certificate lookup succeeded")
	AssertLessThan(elapsed.Seconds(), 1.0, "client waited for the server's retransmit")
}

// The client waits until TLS dequeues its plaintext, then half-closes. The
// server must account for every byte when the TCP FIN reaches its TLS session.
func TlsFinDrainTest(s *TlsTapSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	uri := "tls://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1

	Log(serverVpp.Vppctl("test tls server uri " + uri + " rx-fifo-size 4m"))
	o := clientVpp.Vppctl("test tls client uri " + uri + " send-bytes 1m nclients 16")
	Log(o)
	AssertNotContains(o, "timeout")
	AssertNotContains(o, "connect error")
	var stats string
	Eventually(func() string {
		stats = serverVpp.Vppctl("show test tls server")
		return stats
	}).WithTimeout(30 * time.Second).WithPolling(100 * time.Millisecond).
		Should(ContainSubstring("received bytes 16777216"))
	AssertContains(stats, "accepted connections 16")
}

// The client sends a ClientHello with an empty body and, in the same segment, another record. The
// server must send its alert before it closes, although that record is still unread.
func TlsHandshakeFailAlertTest(s *TlsTapSuite) {
	tlsHandshakeFailAlert(s, net.Dialer{})
}

// As TlsHandshakeFailAlertTest, but the records arrive before the server accepts the connection.
// With TCP_QUICKACK off, the client's kernel holds the ack of the syn-ack and sends it with them.
func TlsHandshakeFailAlertAtAcceptTest(s *TlsTapSuite) {
	tlsHandshakeFailAlert(s, net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 0)
		}); err != nil {
			return err
		}
		return sockErr
	}})
}

func tlsHandshakeFailAlert(s *TlsTapSuite, dialer net.Dialer) {
	const timeout = 10 * time.Second
	server := s.Containers.ServerVpp.VppInstance
	address := JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	AssertContains(server.Vppctl("test tls server uri tls://"+address), "server started")
	listeners := server.Vppctl("show session")
	defer tlsTapAddClientAddress(s)()

	dialer.Timeout = timeout
	socket, err := dialer.Dial("tcp4", address)
	AssertNil(err)
	raw := socket.(*net.TCPConn)
	defer raw.Close()
	AssertNil(raw.SetDeadline(time.Now().Add(timeout)))
	records := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x16, 0x03, 0x01, 0x00, 0x01, 0x00}
	_, err = raw.Write(records)
	AssertNil(err)
	reply, err := io.ReadAll(raw)
	AssertNil(err, "expected the server's alert and FIN, got %d bytes", len(reply))
	Expect(reply).NotTo(BeEmpty(), "the server must reply with an alert")
	AssertEqual(byte(0x15), reply[0], "the server's reply must be an alert record")
	AssertNil(raw.Close())
	Eventually(func() string { return server.Vppctl("show session") }, 20*time.Second, 100*time.Millisecond).
		Should(Equal(listeners), "server cleaned up the accepted session")
}

// The client gives up while the app looks up the cert, so the server frees the connection before
// the app replies. The late reply must not reach the freed connection.
func TlsAsyncCertLateReplyTest(s *TlsTapSuite) {
	const timeout = 10 * time.Second
	server := s.Containers.ServerVpp.VppInstance
	address := JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	AssertContains(server.Vppctl("test tls server async-cert-hold uri tls://"+address), "server started")
	listeners := server.Vppctl("show session")
	defer tlsTapAddClientAddress(s)()

	socket, err := net.DialTimeout("tcp4", address, timeout)
	AssertNil(err)
	raw := socket.(*net.TCPConn)
	defer raw.Close()
	AssertNil(raw.SetDeadline(time.Now().Add(500 * time.Millisecond)))
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: tlsTestServerName})
	Expect(conn.Handshake()).To(HaveOccurred(), "the handshake must wait for the held cert")
	AssertNil(raw.Close())
	AssertContains(server.Vppctl("show test tls server"), "async cert requests 1")
	Eventually(func() string { return server.Vppctl("show session") }, 20*time.Second, 100*time.Millisecond).
		Should(Equal(listeners), "server freed the connection")

	AssertContains(server.Vppctl("test tls server release-certs"), "released 1 cert requests")
	// The reply is an rpc, so check once vpp handled it
	time.Sleep(200 * time.Millisecond)
	AssertContains(server.Vppctl("show test tls server"), "async cert requests 1")
	Expect(server.Vppctl("show session")).To(Equal(listeners))
}

// A datagram that is not a ClientHello opens a dtls session on which the server has nothing to
// resend. The server must close it once the handshake has waited for the peer long enough.
func TlsDtlsIdleHandshakeTest(s *TlsTapSuite) {
	server := s.Containers.ServerVpp.VppInstance
	address := JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	AssertContains(server.Vppctl("test tls server uri dtls://"+address), "server started")
	listeners := server.Vppctl("show session")
	defer tlsTapAddClientAddress(s)()

	conn, err := net.Dial("udp4", address)
	AssertNil(err)
	defer conn.Close()
	_, err = conn.Write([]byte("not a dtls record"))
	AssertNil(err)
	Eventually(func() string { return server.Vppctl("show session") }, 5*time.Second, 100*time.Millisecond).
		ShouldNot(Equal(listeners), "the datagram opens a session")
	Eventually(func() string { return server.Vppctl("show session") }, 20*time.Second, 500*time.Millisecond).
		Should(Equal(listeners), "server closed the idle handshake")
}

// Go TLS also accepts a bare TCP FIN at a record boundary. Keep it distinct
// from a close_notify so the test can require the alert before the FIN.
type rawTlsCloseNotifyConn struct {
	net.Conn
	pending *bytes.Buffer
}

func (c *rawTlsCloseNotifyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		err = fmt.Errorf("TCP EOF before TLS close_notify")
	}
	return n, err
}

func (c *rawTlsCloseNotifyConn) Write(p []byte) (int, error) {
	if c.pending != nil {
		return c.pending.Write(p)
	}
	return c.Conn.Write(p)
}

func Tls12PeerCloseNotifyTest(s *TlsTapSuite) {
	tlsPeerCloseNotify(s, tls.VersionTLS12)
}

func Tls13PeerCloseNotifyTest(s *TlsTapSuite) {
	tlsPeerCloseNotify(s, tls.VersionTLS13)
}

func tlsPeerCloseNotify(s *TlsTapSuite, version uint16) {
	const timeout = 10 * time.Second
	server := s.Containers.ServerVpp.VppInstance
	serverIf := s.Interfaces.Server
	address := JoinHostPort(serverIf.Ip4AddressString(), s.Ports.Port1)
	cmd := "test tls server uri tls://" + address
	if version == tls.VersionTLS13 {
		// Leave room for the final plaintext and alert to reach TLS while
		// the echo is blocked on the client's TCP receive window.
		cmd += " echo rx-fifo-size 1m"
	} else {
		AssertEmpty(server.Vppctl("tls openssl set-tls max-pipelines 2"))
	}
	AssertContains(server.Vppctl(cmd), "server started")
	listeners := server.Vppctl("show session")
	defer tlsTapAddClientAddress(s)()

	socket, err := net.DialTimeout("tcp4", address, timeout)
	AssertNil(err)
	raw := socket.(*net.TCPConn)
	defer raw.Close()
	AssertNil(raw.SetReadBuffer(32 << 10))
	if version == tls.VersionTLS12 {
		AssertNil(raw.SetWriteBuffer(1 << 20))
	}
	AssertNil(raw.SetDeadline(time.Now().Add(timeout)))
	wire := &rawTlsCloseNotifyConn{Conn: raw}
	conn := tls.Client(wire, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
	})
	data := bytes.Repeat([]byte("TLS data before close_notify\n"), 1<<15)
	write := func(p []byte) {
		n, err := conn.Write(p)
		AssertNil(err, "write TLS plaintext (%d of %d bytes)", n, len(p))
		AssertEqual(len(p), n)
	}
	checkReceived := func(size int) {
		Eventually(func() string { return server.Vppctl("show test tls server") }, timeout, 100*time.Millisecond).
			Should(MatchRegexp(fmt.Sprintf(`(?m)^received bytes %d\r?$`, size)))
	}
	prefix := len(data) - 64
	if version == tls.VersionTLS13 {
		AssertNil(conn.Handshake(), "complete the TLS 1.3 handshake")
		// The final burst exceeds the 512 KiB transport TX FIFO, the
		// app TX FIFO, and the client's TCP receive buffer combined.
		const finalBurstSize = 768 << 10
		const burstSize = 16 << 10
		prefix = len(data) - finalBurstSize
		var echoed [burstSize]byte
		for burst := range slices.Chunk(data[:prefix], burstSize) {
			AssertNil(raw.SetDeadline(time.Now().Add(timeout)))
			write(burst)
			_, err := io.ReadFull(conn, echoed[:len(burst)])
			AssertNil(err, "read TLS echo before sending the next burst")
			Expect(bytes.Equal(burst, echoed[:len(burst)])).To(BeTrue(), "server echoed the burst")
		}
	} else {
		write(data[:prefix])
		checkReceived(prefix)
	}

	// Send the final application data and alert in one TCP write. This also
	// lets OpenSSL read-ahead see both records in the TLS 1.2 case.
	var records bytes.Buffer
	wire.pending = &records
	write(data[prefix:])
	AssertNil(conn.CloseWrite(), "build close_notify while TCP stays open")
	wire.pending = nil
	AssertNil(raw.SetWriteDeadline(time.Now().Add(timeout)))
	_, err = records.WriteTo(raw)
	AssertNil(err, "send the final records while TCP stays open")
	if version == tls.VersionTLS13 {
		waitForTlsCloseWithQueuedEcho(server, raw, timeout)
	}

	AssertNil(raw.SetReadDeadline(time.Now().Add(timeout)))
	reply, err := io.ReadAll(conn)
	AssertNil(err, "expected the server's close_notify while client TCP stays open")
	if version == tls.VersionTLS13 {
		AssertEqual(len(data)-prefix, len(reply))
		Expect(bytes.Equal(data[prefix:], reply)).To(BeTrue(), "server echoed the final burst before close_notify")
	} else {
		AssertEqual(0, len(reply))
	}

	AssertNil(raw.SetReadDeadline(time.Now().Add(timeout)))
	var trailing [1]byte
	n, err := raw.Read(trailing[:])
	AssertEqual(0, n)
	AssertEqual(io.EOF, err, "TCP FIN follows the server's close_notify")
	AssertNil(raw.Close())
	checkReceived(len(data))
	Eventually(func() string { return server.Vppctl("show session") }, 20*time.Second, 100*time.Millisecond).
		Should(Equal(listeners), "server cleaned up the accepted session")
}

func waitForTlsCloseWithQueuedEcho(server *VppInstance, raw *net.TCPConn, timeout time.Duration) {
	// Match each session header and its indented details. The TLS session's
	// transport handle must point to the TCP connection on this socket.
	const details = `(?:\r?\n[ \t][^\r\n]*)*`
	endpoints := regexp.QuoteMeta(raw.RemoteAddr().String() + "->" + raw.LocalAddr().String())
	tcpSession := regexp.MustCompile(`(?m)^\[([0-9]+:[0-9]+)\]\[T\] ` + endpoints + `[ \t]+ESTABLISHED\b` + details)
	tlsSession := regexp.MustCompile(`(?m)^\[[0-9]+:[0-9]+\]\[TLS\][^\r\n]* ts ([0-9]+:[0-9]+)[ \t]+CLOSING\b` + details)
	Eventually(func(g Gomega) {
		sessions := server.Vppctl("show session verbose 2")
		tcp := tcpSession.FindStringSubmatch(sessions)
		g.Expect(tcp).To(HaveLen(2), "TCP must remain established:\n%s", sessions)
		g.Expect(tcp[0]).To(ContainSubstring("snd_wnd 0 "), "the client's TCP receive window must be closed")
		g.Expect(tcp[0]).To(MatchRegexp(`Tx fifo: cursize [1-9][0-9]* [^\r\n]*want_deq 1\b`),
			"TLS must be waiting for space in the TCP TX FIFO")
		tls := tlsSession.FindStringSubmatch(sessions)
		g.Expect(tls).To(HaveLen(2), "VPP must process close_notify before the client drains the echo:\n%s", sessions)
		g.Expect(tls[1]).To(Equal(tcp[1]), "the closing TLS session must belong to the client's TCP connection")
		g.Expect(tls[0]).To(MatchRegexp(`Rx fifo: cursize [1-9][0-9]* `), "the app must still have plaintext to echo")
		g.Expect(tls[0]).To(MatchRegexp(`Tx fifo: cursize [1-9][0-9]* `), "the app must still have echo queued for TLS")
	}, timeout, 100*time.Millisecond).Should(Succeed())
}

// The TAP bridge has no address for a Linux client by default. Returns the
// function that removes it again.
func tlsTapAddClientAddress(s *TlsTapSuite) func() {
	serverIf := s.Interfaces.Server
	clientPrefix, err := serverIf.Ip4AddrAllocator.NewIp4InterfaceAddress(serverIf.NetworkNumber)
	AssertNil(err)
	output, err := exec.Command("ip", "addr", "add", clientPrefix, "dev", serverIf.Bridge).CombinedOutput()
	AssertNil(err, string(output))
	return func() {
		output, err := exec.Command("ip", "addr", "del", clientPrefix, "dev", serverIf.Bridge).CombinedOutput()
		AssertNil(err, string(output))
	}
}

func Tls12ShutdownRxTest(s *TlsTapSuite) {
	tlsShutdownRx(s, tls.VersionTLS12)
}

func Tls13ShutdownRxTest(s *TlsTapSuite) {
	tlsShutdownRx(s, tls.VersionTLS13)
}

// The server sends a greeting and shuts down its side on accept. It must
// keep receiving after its close_notify and FIN, and get all data before the
// client's close.
func tlsShutdownRx(s *TlsTapSuite, version uint16) {
	const timeout = 10 * time.Second
	server := s.Containers.ServerVpp.VppInstance
	address := JoinHostPort(s.Interfaces.Server.Ip4AddressString(), s.Ports.Port1)
	AssertContains(server.Vppctl("test tls server uri tls://"+address+" shutdown"), "server started")
	listeners := server.Vppctl("show session")
	defer tlsTapAddClientAddress(s)()

	socket, err := net.DialTimeout("tcp4", address, timeout)
	AssertNil(err)
	raw := socket.(*net.TCPConn)
	defer raw.Close()
	AssertNil(raw.SetDeadline(time.Now().Add(timeout)))
	conn := tls.Client(&rawTlsCloseNotifyConn{Conn: raw}, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
	})
	greeting, err := io.ReadAll(conn)
	AssertNil(err, "expected the server's close_notify before its TCP FIN")
	AssertEqual("hello from test tls server\n", string(greeting))
	var trailing [1]byte
	n, err := raw.Read(trailing[:])
	AssertEqual(0, n)
	AssertEqual(io.EOF, err, "TCP FIN follows the server's close_notify")

	// Close right away, so the FIN can arrive while the server still decrypts
	data := bytes.Repeat([]byte("TLS data after the server's shutdown\n"), 1<<14)
	n, err = conn.Write(data)
	AssertNil(err)
	AssertEqual(len(data), n)
	AssertNil(conn.Close())
	Eventually(func() string { return server.Vppctl("show test tls server") }, timeout, 100*time.Millisecond).
		Should(MatchRegexp(fmt.Sprintf(`(?m)^received bytes %d\r?$`, len(data))),
			"server receives all data sent after its shutdown")
	Eventually(func() string { return server.Vppctl("show session") }, 20*time.Second, 100*time.Millisecond).
		Should(Equal(listeners), "server cleaned up the accepted session")
}

func tlsCmd(cmd string, engine tlsTestEngine) string {
	if engine.cliArg == "" {
		return cmd
	}
	return cmd + " " + engine.cliArg
}

func TlsCrlRejectThenAllowTest(s *TlsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	a := s.CreateTlsCrlTestArtifacts("tls", s.Interfaces.Server.Ip4AddressString(),
		s.Containers.ServerVpp, s.Containers.ClientVpp)

	Log(serverVpp.Vppctl("test tls server cert " + a.ServerCert + " key " + a.ServerKey + " uri tls://" + serverAddress))

	uri := "tls://" + serverAddress
	o := clientVpp.Vppctl("test tls client verify peer ca-cert " + a.CaCert + " crl " + a.Crl + " uri " + uri)
	Log(o)
	AssertContains(o, "connect error failed tls handshake")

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
}

func TlsAlpMatchTest(s *TlsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 2 uri tls://" + serverAddress))

	uri := "tls://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 2 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// selected based on 1:1 match
	AssertContains(o, "ALPN selected: h2")
}

func TlsAlpnOverlapMatchTest(s *TlsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 2 alpn-proto2 1 uri tls://" + serverAddress))

	uri := "tls://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 3 alpn-proto2 2 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// selected based on overlap
	AssertContains(o, "ALPN selected: h2")
}

func TlsAlpnServerPriorityMatchTest(s *TlsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 2 alpn-proto2 1 uri tls://" + serverAddress))

	uri := "tls://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 1 alpn-proto2 2 uri " + uri)
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// selected based on server priority
	AssertContains(o, "ALPN selected: h2")
}

func TlsAlpnMismatchTest(s *TlsSuite) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl("test tls server alpn-proto1 2 alpn-proto2 1 uri tls://" + serverAddress))

	uri := "tls://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl("test tls client alpn-proto1 3 alpn-proto2 4 uri " + uri)
	Log(o)
	AssertNotContains(o, "timeout")
	AssertNotContains(o, "ALPN selected")
	// connection refused on mismatch
	AssertContains(o, "connect error failed tls handshake")
}

func TlsAlpnEmptyServerListTest(s *TlsSuite) {
	tlsAlpnEmptyServerListTest(s, tlsTestEngine{})
}

func TlsPicotlsAlpnEmptyServerListTest(s *TlsSuite) {
	tlsAlpnEmptyServerListTest(s, tlsEnginePicotls)
}

func tlsAlpnEmptyServerListTest(s *TlsSuite, engine tlsTestEngine) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl(tlsCmd("test tls server uri tls://"+serverAddress, engine)))

	uri := "tls://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl(tlsCmd("test tls client alpn-proto1 1 alpn-proto2 2 uri "+uri, engine))
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// no alpn negotiation
	AssertContains(o, "ALPN selected: none")
}

func TlsAlpnEmptyClientListTest(s *TlsSuite) {
	tlsAlpnEmptyClientListTest(s, tlsTestEngine{})
}

func TlsPicotlsAlpnEmptyClientListTest(s *TlsSuite) {
	tlsAlpnEmptyClientListTest(s, tlsEnginePicotls)
}

func tlsAlpnEmptyClientListTest(s *TlsSuite, engine tlsTestEngine) {
	serverAddress := s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1
	Log(s.Containers.ServerVpp.VppInstance.Vppctl(tlsCmd("test tls server alpn-proto1 2 alpn-proto2 1 uri tls://"+serverAddress, engine)))

	uri := "tls://" + serverAddress
	o := s.Containers.ClientVpp.VppInstance.Vppctl(tlsCmd("test tls client uri "+uri, engine))
	Log(o)
	AssertNotContains(o, "connect failed")
	AssertNotContains(o, "timeout")
	// no alpn negotiation
	AssertContains(o, "ALPN selected: none")
}
