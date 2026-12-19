package main

import (
	"strings"

	. "fd.io/hs-test/infra"
)

func init() {
	RegisterNoTopoSuite("NoTopoSuiteUnitTests", HttpUnitTest, CoverageOnlyNoTopoTest(TcpUnitTest), UdpUnitTest,
		CoverageOnlyNoTopoTest(SvmUnitTest), CoverageOnlyNoTopoTest(SessionUnitTest), QuicUnitTest, QuicQuiclyUnitTest,
		SessionSegmentHandlesTest, SessionSegmentAddsMqFullTest,
		SessionFlushDetachTest, SessionForceDetachReuseTest, SessionCtStalePeerTest,
		SessionDrainHoCleanupTest, SessionHoDeleteRpcTest,
		SessionHoMigratingCleanupTest, SessionCtConnectDetachTest,
		SessionHoTransportCleanupTest, SessionCtAcceptDetachTest, SessionAppNameTest)
	RegisterNoTopoMWTests(HttpListenerMetadataMWTest, SessionListenerWorkerUpdateMWTest,
		SessionSegmentAddOrderMWTest, SessionMqCongestedMWTest, SessionDetachedSmsMWTest,
		SessionCtAllocRetryMWTest, SessionWrkFreeEvtsMWTest)
}

func runUnitTest(s *NoTopoSuite, vppCmd string) {
	vpp := s.Containers.Vpp.VppInstance
	o := vpp.Vppctl(vppCmd)
	Log(o)
	AssertNotContains(o, "FAIL:")
	output := strings.TrimSpace(o)
	AssertEqual("SUCCESS", output[strings.LastIndexByte(output, '\n')+1:], "expected the CLI suite to finish")
}

func HttpUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test http all")
}

func HttpListenerMetadataMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test http listener-metadata")
}

func QuicUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test quic all")
}

func QuicQuiclyUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test quicly all")
}

func TcpUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test tcp all")
}

func UdpUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test udp all")
}

func SvmUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test svm fifo all")
}

func SessionListenerWorkerUpdateMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test session listener-worker-update")
}

func SessionSegmentAddOrderMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test session segment-add-order")
}

func SessionSegmentHandlesTest(s *NoTopoSuite) {
	runUnitTest(s, "test session segment-handles")
}

func SessionSegmentAddsMqFullTest(s *NoTopoSuite) {
	runUnitTest(s, "test session segment-adds-mq-full")
}

func SessionMqCongestedMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test session mq-congested")
}

func SessionDetachedSmsMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test session detached-sms")
}

func SessionFlushDetachTest(s *NoTopoSuite) {
	runUnitTest(s, "test session flush-detach")
}

func SessionForceDetachReuseTest(s *NoTopoSuite) {
	runUnitTest(s, "test session force-detach-reuse")
}

func SessionCtStalePeerTest(s *NoTopoSuite) {
	runUnitTest(s, "test session ct-stale-peer")
}

func SessionCtAllocRetryMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test session ct-alloc-retry")
}

func SessionAppNameTest(s *NoTopoSuite) {
	runUnitTest(s, "test session app-name")
}

func SessionDrainHoCleanupTest(s *NoTopoSuite) {
	runUnitTest(s, "test session drain-ho-cleanup")
}

func SessionHoDeleteRpcTest(s *NoTopoSuite) {
	runUnitTest(s, "test session ho-delete-rpc")
}

func SessionHoMigratingCleanupTest(s *NoTopoSuite) {
	runUnitTest(s, "test session ho-migrating-cleanup")
}

func SessionCtConnectDetachTest(s *NoTopoSuite) {
	runUnitTest(s, "test session ct-connect-detach")
}

func SessionHoTransportCleanupTest(s *NoTopoSuite) {
	runUnitTest(s, "test session ho-transport-cleanup")
}

func SessionCtAcceptDetachTest(s *NoTopoSuite) {
	runUnitTest(s, "test session ct-accept-detach")
}

func SessionWrkFreeEvtsMWTest(s *NoTopoSuite) {
	s.CpusPerVppContainer = 3
	s.SetupTest()
	runUnitTest(s, "test session wrk-free-evts")
}

func SessionUnitTest(s *NoTopoSuite) {
	runUnitTest(s, "test session all")
}
