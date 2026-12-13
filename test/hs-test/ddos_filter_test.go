package main

import (
	"regexp"
	"strconv"

	. "fd.io/hs-test/infra"
)

func init() {
	RegisterVethsSuite("VethsSuiteDDoS", DDoSFilterIcmpDropTest, DDoSFilterTcpPortDropTest, DDoSFilterPermitOverrideTest,
		DDoSFilterRuleDeleteTest, DDoSFilterTupleMergeTest)
}

func ddosFilterPingLoss(s *VethsSuite) float64 {
	o := s.Containers.ClientVpp.VppInstance.Vppctl("ping " + s.Interfaces.Server.Ip4AddressString() +
		" repeat 10 interval 0.01")
	Log(o)
	m := regexp.MustCompile(`(\d+\.?\d*)\s*%\s*packet loss`).FindStringSubmatch(o)
	AssertEqual(2, len(m), "no packet loss line in ping output")
	loss, err := strconv.ParseFloat(m[1], 64)
	AssertNil(err)
	return loss
}

func ddosFilterArm(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	Log(s.Containers.ClientVpp.VppInstance.Vppctl("ping " + s.Interfaces.Server.Ip4AddressString() + " repeat 2"))
	AssertEqual(float64(0), ddosFilterPingLoss(s), "ping lost packets before the filter was armed")
	Log(serverVpp.Vppctl("set interface ddos-filter " + s.Interfaces.Server.VppName()))
	AssertContains(serverVpp.Vppctl("show interface features "+s.Interfaces.Server.VppName()),
		"ddos-filter")
}

func ddosFilterRule(s *VethsSuite, rule string) {
	o := s.Containers.ServerVpp.VppInstance.Vppctl("ddos-filter rule add " + rule)
	Log(o)
	AssertNotContains(o, "error")
}

func ddosFilterHttpGet(s *VethsSuite, port string) string {
	o := s.Containers.ClientVpp.VppInstance.Vppctl("http cli client uri http://" +
		s.Interfaces.Server.Ip4AddressString() + ":" + port + "/show/version")
	Log(o)
	return o
}

func DDoSFilterIcmpDropTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	ddosFilterArm(s)
	ddosFilterRule(s, "order 10 dst "+s.Interfaces.Server.Ip4AddressString()+"/32 proto 1 action drop")

	AssertEqual(float64(100), ddosFilterPingLoss(s), "ICMP to a dropped prefix got through")
	o := serverVpp.Vppctl("show ddos-filter rules")
	Log(o)
	AssertContains(o, "drop")
	o = serverVpp.Vppctl("show ddos-filter aggregate-counters")
	Log(o)
	m := regexp.MustCompile(`Dropped:\s+(\d+)`).FindStringSubmatch(o)
	AssertEqual(2, len(m), "no Dropped line in aggregate counters")
	AssertEqual("10", m[1], "aggregate counters do not show the 10 dropped echo requests")
}

func DDoSFilterTcpPortDropTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	serverVpp.Vppctl("http cli server uri http://" + s.Interfaces.Server.Ip4AddressString() + ":" + s.Ports.Port1)
	ddosFilterArm(s)

	ddosFilterRule(s, "order 10 dst "+s.Interfaces.Server.Ip4AddressString()+"/32 proto 6 dst-port "+
		s.Ports.Port2+" action drop")
	AssertContains(ddosFilterHttpGet(s, s.Ports.Port1), "<html>", "a rule on another port dropped HTTP")
	AssertEqual(float64(0), ddosFilterPingLoss(s), "a TCP rule dropped ICMP")

	ddosFilterRule(s, "order 20 dst "+s.Interfaces.Server.Ip4AddressString()+"/32 proto 6 dst-port "+
		s.Ports.Port1+" action drop")
	AssertNotContains(ddosFilterHttpGet(s, s.Ports.Port1), "<html>", "HTTP to a dropped port got through")
}

func DDoSFilterPermitOverrideTest(s *VethsSuite) {
	ddosFilterArm(s)
	ddosFilterRule(s, "order 20 dst "+s.Interfaces.Server.Ip4AddressString()+"/24 action drop")
	AssertEqual(float64(100), ddosFilterPingLoss(s), "ICMP to a dropped prefix got through")

	ddosFilterRule(s, "order 10 dst "+s.Interfaces.Server.Ip4AddressString()+"/32 proto 1 action permit")
	AssertEqual(float64(0), ddosFilterPingLoss(s), "a higher-precedence permit did not override the drop")
}

func DDoSFilterRuleDeleteTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	ddosFilterArm(s)
	ddosFilterRule(s, "order 10 dst "+s.Interfaces.Server.Ip4AddressString()+"/32 action drop")
	AssertEqual(float64(100), ddosFilterPingLoss(s), "ICMP to a dropped prefix got through")

	Log(serverVpp.Vppctl("ddos-filter rule del all"))
	AssertEqual(float64(0), ddosFilterPingLoss(s), "traffic still dropped after the rule was deleted")
}

func DDoSFilterTupleMergeTest(s *VethsSuite) {
	serverVpp := s.Containers.ServerVpp.VppInstance
	ddosFilterArm(s)
	for i, prefix := range []string{"10.40.0.0/24", "10.41.0.0/23", "10.42.0.0/22", "10.43.0.0/21"} {
		ddosFilterRule(s, "order "+strconv.Itoa(10*(i+1))+" dst "+prefix+" action drop")
	}
	o := serverVpp.Vppctl("show ddos-filter tuples")
	Log(o)
	AssertContains(o, "tuples: 1")
	AssertContains(o, "tuple-merge: on")
	AssertEqual(float64(0), ddosFilterPingLoss(s), "rules for other prefixes dropped ICMP")
}
