package main

import (
	"regexp"
	"strconv"

	. "fd.io/hs-test/infra"
)

func init() {
	RegisterVethsSuite("VethsSuiteMiscNsim", NsimLossTest)
}
func NsimLossTest(s *VethsSuite) {
	clientVpp := s.Containers.ClientVpp.VppInstance
	serverIp := s.Interfaces.Server.Ip4AddressString()
	pingRe := regexp.MustCompile(`(\d+) sent, (\d+) received, (\d+\.?\d*)\s*% packet loss`)

	// Resolve ARP on both sides before nsim is enabled, otherwise the first
	// pings are dropped in ip4-glean and add to the measured loss
	o := clientVpp.Vppctl("ping " + serverIp + " repeat 10 interval 0.01")
	Log(o)
	m := pingRe.FindStringSubmatch(o)
	AssertNotNil(m, "Error when parsing warm-up ping stats.")
	AssertNotEqual("0", m[2], "No warm-up ping replies, neighbors not resolved")

	Log(clientVpp.Vppctl("set nsim poll-main-thread delay 0.01 ms bandwidth 40 gbit packet-size 1400 drop-fraction 0.1"))
	Log(clientVpp.Vppctl("nsim output-feature enable-disable " + s.Interfaces.Client.VppName()))
	o = clientVpp.Vppctl("show nsim")
	AssertNotContains(o, "nsim not enabled")
	o = clientVpp.Vppctl("ping " + serverIp + " repeat 10000 interval 0.0001")
	m = pingRe.FindStringSubmatch(o)
	AssertNotNil(m, "Error when parsing stats.")
	Log(m[0])

	// The loss model is seeded, so nsim's own drop ratio does not depend on
	// timing and can be checked on every build
	o = clientVpp.Vppctl("show nsim verbose")
	c := regexp.MustCompile(`counters: packets (\d+) drops (\d+)`).FindStringSubmatch(o)
	AssertNotNil(c, "Error when parsing nsim counters.")
	Log(c[0])
	packets, err := strconv.ParseFloat(c[1], 64)
	AssertNil(err)
	drops, err := strconv.ParseFloat(c[2], 64)
	AssertNil(err)
	AssertGreaterThan(packets, float64(0))
	AssertEqualWithinThreshold(100*drops/packets, float64(10), float64(1), "nsim drop rate not ~10%%")

	// Ping also counts as lost the replies still in flight when it stops,
	// so its loss is a bit above nsim's and grows with the round trip time
	if !s.CoverageRun && !IsAsanBuild() {
		packetLoss, err := strconv.ParseFloat(m[3], 64)
		AssertNil(err)
		AssertEqualWithinThreshold(packetLoss, float64(10), float64(1), "Packet loss not ~10%%")
	}
}
