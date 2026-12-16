/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

package tcpharness

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var testSynOptions = []layers.TCPOption{
	{
		OptionType: layers.TCPOptionKindMSS,
		OptionData: []byte{0x05, 0xb4},
	},
	{
		OptionType: layers.TCPOptionKindSACKPermitted,
	},
	{
		OptionType: layers.TCPOptionKindNop,
	},
	{
		OptionType: layers.TCPOptionKindNop,
	},
	{
		OptionType: layers.TCPOptionKindTimestamps,
		OptionData: []byte{0, 0, 0, 11, 0, 0, 0, 22},
	},
	{
		OptionType: layers.TCPOptionKindWindowScale,
		OptionData: []byte{7},
	},
}

func buildTestIPv4TCPPacket(t *testing.T, flags uint8,
	options []layers.TCPOption) []byte {
	t.Helper()

	ipv4 := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Id:       12345,
		Flags:    layers.IPv4DontFragment,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP("10.0.0.1").To4(),
		DstIP:    net.ParseIP("10.0.0.2").To4(),
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(40000),
		DstPort: layers.TCPPort(1234),
		Seq:     1000,
		Ack:     2000,
		FIN:     flags&tcpFlagFin != 0,
		SYN:     flags&tcpFlagSyn != 0,
		RST:     flags&tcpFlagRst != 0,
		PSH:     flags&tcpFlagPsh != 0,
		ACK:     flags&tcpFlagAck != 0,
		URG:     flags&tcpFlagUrg != 0,
		ECE:     flags&tcpFlagEce != 0,
		CWR:     flags&tcpFlagCwr != 0,
		Window:  65535,
		Options: options,
	}
	if err := tcp.SetNetworkLayerForChecksum(ipv4); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum failed: %v", err)
	}

	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}, ipv4, tcp); err != nil {
		t.Fatalf("SerializeLayers failed: %v", err)
	}
	return buffer.Bytes()
}

func decodedTestIPv4TCP(t *testing.T, raw []byte) (*layers.IPv4, *layers.TCP) {
	t.Helper()

	packet := gopacket.NewPacket(raw, layers.LinkTypeRaw, gopacket.Default)
	if errLayer := packet.ErrorLayer(); errLayer != nil {
		t.Fatalf("packet decode failed: %v", errLayer.Error())
	}
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if ipLayer == nil || tcpLayer == nil {
		t.Fatalf("expected IPv4/TCP packet")
	}
	return ipLayer.(*layers.IPv4), tcpLayer.(*layers.TCP)
}

func testTCPOption(tcp *layers.TCP,
	kind layers.TCPOptionKind) (layers.TCPOption, bool) {
	for _, option := range tcp.Options {
		if option.OptionType == kind {
			return option, true
		}
	}
	return layers.TCPOption{}, false
}

func assertTestTCPOption(t *testing.T, tcp *layers.TCP, kind layers.TCPOptionKind,
	data []byte) {
	t.Helper()
	option, ok := testTCPOption(tcp, kind)
	if !ok {
		t.Fatalf("missing TCP option %s in %v", kind, tcp.Options)
	}
	if data != nil && !bytes.Equal(data, option.OptionData) {
		t.Fatalf("option %s data = %v, want %v", kind, option.OptionData, data)
	}
}

func testPacket(src, dst string, srcPort, dstPort uint16, seq, ack uint32,
	payloadLen int, flags uint8, sackBlocks int, timestamp time.Time) PcapIPv4TCPPacket {
	return PcapIPv4TCPPacket{
		Timestamp:  timestamp,
		SrcIP:      net.ParseIP(src),
		DstIP:      net.ParseIP(dst),
		SrcPort:    srcPort,
		DstPort:    dstPort,
		Seq:        seq,
		Ack:        ack,
		Flags:      flags,
		PayloadLen: payloadLen,
		SackBlocks: sackBlocks,
	}
}

func TestTcpHarnessNFQueueDropIndicesUseFirstSeenDataSeq(t *testing.T) {
	h := &NFQueueHelper{
		cfg: NFQueueConfig{
			DropRetransmitCount: 1,
		},
		dropDataPacketIndices: map[uint32]struct{}{2: {}},
		retransmitTargets:     make(map[uint32]uint32),
		seenDataSeqs:          make(map[uint32]struct{}),
		originalDroppedSeqs:   make(map[uint32]struct{}),
	}

	first := PcapIPv4TCPPacket{Seq: 1000, PayloadLen: 100}
	drop, originalDrop := h.dataPacketDropDecisionLocked(first)
	if drop || originalDrop || h.dataSeen != 1 {
		t.Fatalf("first segment: drop=%v original=%v dataSeen=%d", drop, originalDrop, h.dataSeen)
	}

	drop, originalDrop = h.dataPacketDropDecisionLocked(first)
	if drop || originalDrop || h.dataSeen != 1 {
		t.Fatalf("duplicate segment changed index: drop=%v original=%v dataSeen=%d",
			drop, originalDrop, h.dataSeen)
	}

	second := PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100}
	drop, originalDrop = h.dataPacketDropDecisionLocked(second)
	if !drop || !originalDrop || h.dataSeen != 2 {
		t.Fatalf("second first-seen segment: drop=%v original=%v dataSeen=%d",
			drop, originalDrop, h.dataSeen)
	}

	drop, originalDrop = h.dataPacketDropDecisionLocked(second)
	if !drop || originalDrop || h.dataSeen != 2 || h.retransmitCount != 1 {
		t.Fatalf("first retransmit of dropped segment: drop=%v original=%v dataSeen=%d retransmits=%d",
			drop, originalDrop, h.dataSeen, h.retransmitCount)
	}

	third := PcapIPv4TCPPacket{Seq: 1200, PayloadLen: 100}
	drop, originalDrop = h.dataPacketDropDecisionLocked(third)
	if drop || originalDrop || h.dataSeen != 3 {
		t.Fatalf("third first-seen segment: drop=%v original=%v dataSeen=%d",
			drop, originalDrop, h.dataSeen)
	}

	h.StopDrops()
	drop, originalDrop = h.dataPacketDropDecisionLocked(second)
	if drop || originalDrop || h.dataSeen != 3 || h.retransmitCount != 2 {
		t.Fatalf("accepted retransmit of dropped segment: drop=%v original=%v dataSeen=%d retransmits=%d",
			drop, originalDrop, h.dataSeen, h.retransmitCount)
	}
}

func TestTcpHarnessNFQueueDropRetransmitCount(t *testing.T) {
	h := &NFQueueHelper{
		cfg: NFQueueConfig{
			DropRetransmitCount: 3,
		},
		dropDataPacketIndices: map[uint32]struct{}{1: {}},
		retransmitTargets:     make(map[uint32]uint32),
		seenDataSeqs:          make(map[uint32]struct{}),
		originalDroppedSeqs:   make(map[uint32]struct{}),
	}

	seg := PcapIPv4TCPPacket{Seq: 1000, PayloadLen: 100}

	// Original transmission is dropped and arms the retransmit counter.
	drop, originalDrop := h.dataPacketDropDecisionLocked(seg)
	if !drop || !originalDrop {
		t.Fatalf("original segment: drop=%v original=%v", drop, originalDrop)
	}

	// The next 3 retransmits of the same segment are dropped too.
	for i := 1; i <= 3; i++ {
		drop, originalDrop = h.dataPacketDropDecisionLocked(seg)
		if !drop || originalDrop {
			t.Fatalf("retransmit %d: drop=%v original=%v", i, drop, originalDrop)
		}
	}

	// The 4th retransmit is allowed through (counter exhausted).
	drop, originalDrop = h.dataPacketDropDecisionLocked(seg)
	if drop || originalDrop {
		t.Fatalf("retransmit past count should pass: drop=%v original=%v", drop, originalDrop)
	}
	if h.retransmitCount != 4 {
		t.Fatalf("expected 4 recorded retransmits, got %d", h.retransmitCount)
	}
}

func TestTcpHarnessBuildIPv4AckPacket(t *testing.T) {
	raw, err := buildIPv4AckPacket(net.ParseIP("10.0.0.2"), net.ParseIP("10.0.0.1"),
		1234, 40000, 5000, 1100, 2048, nil,
		[]TcpTestEndpointSackBlock{
			{Left: 1200, Right: 1300},
			{Left: 1400, Right: 1500},
		})
	if err != nil {
		t.Fatalf("buildIPv4AckPacket failed: %v", err)
	}

	packet, ok := parseRawIPv4TCPPacket(raw)
	if !ok {
		t.Fatalf("failed to parse built packet")
	}
	if packet.SrcIP.String() != "10.0.0.2" ||
		packet.DstIP.String() != "10.0.0.1" ||
		packet.SrcPort != 1234 ||
		packet.DstPort != 40000 ||
		packet.Seq != 5000 ||
		packet.Ack != 1100 ||
		packet.Flags != tcpFlagAck ||
		packet.PayloadLen != 0 ||
		packet.SackBlocks != 2 ||
		packet.HasTSOpt ||
		!packet.IsSyntheticAck() {
		t.Fatalf("unexpected built packet: %+v", packet)
	}
}

func TestTcpHarnessBuildIPv4AckPacketTimestamps(t *testing.T) {
	blocks := []TcpTestEndpointSackBlock{
		{Left: 1200, Right: 1300},
		{Left: 1400, Right: 1500},
		{Left: 1600, Right: 1700},
	}
	raw, err := buildIPv4AckPacket(net.ParseIP("10.0.0.2"), net.ParseIP("10.0.0.1"),
		1234, 40000, 5000, 1100, 2048, &TCPTimestamps{TSval: 0xfffffff0, TSecr: 77}, blocks)
	if err != nil {
		t.Fatalf("buildIPv4AckPacket failed: %v", err)
	}

	packet, ok := parseRawIPv4TCPPacket(raw)
	if !ok {
		t.Fatalf("failed to parse built packet")
	}
	if !packet.HasTSOpt || packet.TSval != 0xfffffff0 || packet.TSecr != 77 ||
		packet.SackBlocks != 3 || packet.Ack != 1100 {
		t.Fatalf("unexpected built packet: %+v", packet)
	}

	// The timestamps leave no room for a fourth block
	blocks = append(blocks, TcpTestEndpointSackBlock{Left: 1800, Right: 1900})
	if _, err := buildIPv4AckPacket(net.ParseIP("10.0.0.2"), net.ParseIP("10.0.0.1"),
		1234, 40000, 5000, 1100, 2048, &TCPTimestamps{TSval: 1, TSecr: 1}, blocks); err == nil {
		t.Fatal("expected 4 SACK blocks and timestamps not to fit")
	}
}

func TestNFQueueTimestampsEchoTSRecent(t *testing.T) {
	var ts nfQueueTimestamps

	if got := ts.synthetic(1000); got != nil {
		t.Fatalf("timestamps before the receiver sent any: %+v", got)
	}

	// The receiver acks 1000 and echoes 100, which seeds TS.Recent
	ts.observe(nfQueueRoleEgress, PcapIPv4TCPPacket{Ack: 1000, Flags: tcpFlagAck,
		HasTSOpt: true, TSval: 500, TSecr: 100}, false)
	// In order, so TS.Recent follows
	ts.observe(nfQueueRoleIngress, PcapIPv4TCPPacket{Seq: 1000, PayloadLen: 100,
		HasTSOpt: true, TSval: 101}, false)
	// The hole at 1100 is dropped and the data above it is out of order, so neither counts
	ts.observe(nfQueueRoleIngress, PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100,
		HasTSOpt: true, TSval: 101}, true)
	ts.observe(nfQueueRoleIngress, PcapIPv4TCPPacket{Seq: 1200, PayloadLen: 100,
		HasTSOpt: true, TSval: 102}, false)
	ts.observe(nfQueueRoleEgress, PcapIPv4TCPPacket{Ack: 1100, Flags: tcpFlagAck,
		HasTSOpt: true, TSval: 501, TSecr: 101}, false)

	if got := ts.synthetic(1100); got == nil || got.TSval != 501 || got.TSecr != 101 {
		t.Fatalf("initial ACK timestamps: %+v, want 501/101", got)
	}

	// A dropped retransmit of the hole leaves TS.Recent, the one that arrives fills it
	ts.observe(nfQueueRoleIngress, PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100,
		HasTSOpt: true, TSval: 110}, true)
	ts.observe(nfQueueRoleIngress, PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100,
		HasTSOpt: true, TSval: 120}, false)
	if got := ts.synthetic(1300); got == nil || got.TSval != 501 || got.TSecr != 120 {
		t.Fatalf("partial ACK timestamps: %+v, want 501/120", got)
	}

	// A late echo of the receiver doesn't move TS.Recent back
	ts.observe(nfQueueRoleEgress, PcapIPv4TCPPacket{Ack: 1300, Flags: tcpFlagAck,
		HasTSOpt: true, TSval: 502, TSecr: 101}, false)
	if got := ts.synthetic(1300); got == nil || got.TSval != 502 || got.TSecr != 120 {
		t.Fatalf("timestamps after a late echo: %+v, want 502/120", got)
	}

	// Without timestamps from the receiver, synthetic ACKs carry none
	ts.observe(nfQueueRoleEgress, PcapIPv4TCPPacket{Ack: 1300, Flags: tcpFlagAck}, false)
	if got := ts.synthetic(1300); got != nil {
		t.Fatalf("timestamps the receiver doesn't send: %+v", got)
	}
}

func TestTcpHarnessRewriteIPv4TCPSynOptionsStripSackAndTimestamps(t *testing.T) {
	raw := buildTestIPv4TCPPacket(t, tcpFlagSyn, testSynOptions)
	rewritten, changed, err := rewriteIPv4TCPSynOptions(raw, SynOptionRewriteConfig{
		StripSackPermitted: true,
		StripTimestamps:    true,
	})
	if err != nil {
		t.Fatalf("rewrite failed: %v", err)
	}
	if !changed {
		t.Fatalf("expected SYN rewrite")
	}

	ipv4, tcp := decodedTestIPv4TCP(t, rewritten)
	if int(ipv4.Length) != len(rewritten) {
		t.Fatalf("IPv4 length = %d, want %d", ipv4.Length, len(rewritten))
	}
	if !tcp.SYN || tcp.ACK || len(tcp.Payload) != 0 {
		t.Fatalf("unexpected rewritten TCP flags/payload: %+v payload=%d",
			tcp, len(tcp.Payload))
	}
	if _, ok := testTCPOption(tcp, layers.TCPOptionKindSACKPermitted); ok {
		t.Fatalf("SACK-permitted option still present: %v", tcp.Options)
	}
	if _, ok := testTCPOption(tcp, layers.TCPOptionKindTimestamps); ok {
		t.Fatalf("timestamp option still present: %v", tcp.Options)
	}
	assertTestTCPOption(t, tcp, layers.TCPOptionKindMSS, []byte{0x05, 0xb4})
	assertTestTCPOption(t, tcp, layers.TCPOptionKindWindowScale, []byte{7})

	packet, ok := parseRawIPv4TCPPacket(rewritten)
	if !ok {
		t.Fatalf("rewritten packet did not parse")
	}
	if packet.Flags != tcpFlagSyn || packet.HasTSOpt || packet.SackBlocks != 0 {
		t.Fatalf("unexpected rewritten parsed packet: %+v", packet)
	}
}

func TestTcpHarnessRewriteIPv4TCPSynOptionsStripSackOnly(t *testing.T) {
	raw := buildTestIPv4TCPPacket(t, tcpFlagSyn, testSynOptions)
	rewritten, changed, err := rewriteIPv4TCPSynOptions(raw, SynOptionRewriteConfig{
		StripSackPermitted: true,
	})
	if err != nil {
		t.Fatalf("rewrite failed: %v", err)
	}
	if !changed {
		t.Fatalf("expected SYN rewrite")
	}

	_, tcp := decodedTestIPv4TCP(t, rewritten)
	if _, ok := testTCPOption(tcp, layers.TCPOptionKindSACKPermitted); ok {
		t.Fatalf("SACK-permitted option still present: %v", tcp.Options)
	}
	ts, ok := testTCPOption(tcp, layers.TCPOptionKindTimestamps)
	if !ok {
		t.Fatalf("timestamp option missing: %v", tcp.Options)
	}
	if got := binary.BigEndian.Uint32(ts.OptionData[:4]); got != 11 {
		t.Fatalf("timestamp tsval = %d, want 11", got)
	}
	assertTestTCPOption(t, tcp, layers.TCPOptionKindMSS, []byte{0x05, 0xb4})
	assertTestTCPOption(t, tcp, layers.TCPOptionKindWindowScale, []byte{7})
}

func TestTcpHarnessRewriteIPv4TCPSynOptionsStripTimestampsOnly(t *testing.T) {
	raw := buildTestIPv4TCPPacket(t, tcpFlagSyn, testSynOptions)
	rewritten, changed, err := rewriteIPv4TCPSynOptions(raw, SynOptionRewriteConfig{
		StripTimestamps: true,
	})
	if err != nil {
		t.Fatalf("rewrite failed: %v", err)
	}
	if !changed {
		t.Fatalf("expected SYN rewrite")
	}

	_, tcp := decodedTestIPv4TCP(t, rewritten)
	if _, ok := testTCPOption(tcp, layers.TCPOptionKindTimestamps); ok {
		t.Fatalf("timestamp option still present: %v", tcp.Options)
	}
	assertTestTCPOption(t, tcp, layers.TCPOptionKindSACKPermitted, nil)
	assertTestTCPOption(t, tcp, layers.TCPOptionKindMSS, []byte{0x05, 0xb4})
	assertTestTCPOption(t, tcp, layers.TCPOptionKindWindowScale, []byte{7})
}

func TestTcpHarnessRewriteIPv4TCPSynOptionsNoopCases(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		cfg  SynOptionRewriteConfig
	}{
		{
			name: "rewrite disabled",
			raw:  buildTestIPv4TCPPacket(t, tcpFlagSyn, testSynOptions),
			cfg:  SynOptionRewriteConfig{},
		},
		{
			name: "non syn",
			raw:  buildTestIPv4TCPPacket(t, tcpFlagAck, testSynOptions),
			cfg:  SynOptionRewriteConfig{StripSackPermitted: true, StripTimestamps: true},
		},
		{
			name: "syn ack",
			raw:  buildTestIPv4TCPPacket(t, tcpFlagSyn|tcpFlagAck, testSynOptions),
			cfg:  SynOptionRewriteConfig{StripSackPermitted: true, StripTimestamps: true},
		},
		{
			name: "option free syn",
			raw:  buildTestIPv4TCPPacket(t, tcpFlagSyn, nil),
			cfg:  SynOptionRewriteConfig{StripSackPermitted: true, StripTimestamps: true},
		},
		{
			name: "malformed",
			raw:  []byte{0x45, 0x00},
			cfg:  SynOptionRewriteConfig{StripSackPermitted: true, StripTimestamps: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rewritten, changed, err := rewriteIPv4TCPSynOptions(tt.raw, tt.cfg)
			if err != nil {
				t.Fatalf("rewrite failed: %v", err)
			}
			if changed {
				t.Fatalf("unexpected rewrite")
			}
			if !bytes.Equal(rewritten, tt.raw) {
				t.Fatalf("packet changed: got %v want %v", rewritten, tt.raw)
			}
		})
	}
}

func TestTcpHarnessFlowPacketAssertions(t *testing.T) {
	flow := NewFlow("10.0.0.1", "10.0.0.2", 1234)
	ts := time.Unix(0, 0)
	packets := []PcapIPv4TCPPacket{
		testPacket("10.0.0.1", "10.0.0.2", 40000, 1234,
			1000, 0, 100, tcpFlagAck, 0, ts),
		testPacket("10.0.0.2", "10.0.0.1", 1234, 40000,
			5000, 1000, 0, tcpFlagAck, 1, ts.Add(10*time.Millisecond)),
		testPacket("10.0.0.1", "10.0.0.2", 40000, 1234,
			1000, 0, 100, tcpFlagAck, 0, ts.Add(20*time.Millisecond)),
		testPacket("10.0.0.2", "10.0.0.1", 1234, 40000,
			5000, 1050, 0, tcpFlagAck, 2, ts.Add(30*time.Millisecond)),
		testPacket("10.0.0.1", "10.0.0.2", 40000, 1234,
			900, 0, 0, tcpFlagAck, 0, ts.Add(40*time.Millisecond)),
	}

	if got := flow.ServerSackCount(packets); got != 2 {
		t.Fatalf("ServerSackCount=%d, want 2", got)
	}
	if !flow.HasServerSackWithAtLeastBlocks(packets, 2) {
		t.Fatal("expected server SACK with at least 2 blocks")
	}
	if !flow.HasPartialServerSackAck(packets) {
		t.Fatal("expected partial server SACK ACK")
	}
	if !flow.HasSackDrivenClientRetransmit(packets, 25*time.Millisecond) {
		t.Fatal("expected SACK-driven client retransmit")
	}
	if !flow.HasOldSeqAckOnlyProbe(packets) {
		t.Fatal("expected old-seq ACK-only probe")
	}
}

func TestTcpHarnessRetransmitDrivenBySyntheticSack(t *testing.T) {
	flow := NewFlow("10.0.0.1", "10.0.0.2", 1234)
	droppedSeqs := []uint32{1100, 1300, 1500}
	data := testPacket(flow.ClientIP, flow.ServerIP, 40000, flow.ServerPort,
		1100, 5000, 100, tcpFlagAck, 0, time.Time{})
	natural := testPacket(flow.ServerIP, flow.ClientIP, flow.ServerPort, 40000,
		5000, 1100, 0, tcpFlagAck, 3, time.Time{})
	crafted := natural
	crafted.TTL = syntheticAckTTL
	earlierAckSack := natural
	earlierAckSack.Ack = 1000

	for _, test := range []struct {
		name    string
		packets []PcapIPv4TCPPacket
		want    bool
	}{
		{"crafted SACK drives retransmit", []PcapIPv4TCPPacket{data, crafted, data, natural}, true},
		{"natural SACK arrives first", []PcapIPv4TCPPacket{data, natural, data, crafted}, false},
		{"both SACKs arrive before retransmit", []PcapIPv4TCPPacket{data, crafted, natural, data}, false},
		{"natural SACK acknowledges an earlier sequence", []PcapIPv4TCPPacket{data, crafted, earlierAckSack, data}, false},
		{"retransmit precedes SACK", []PcapIPv4TCPPacket{data, data, crafted}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := flow.HasRetransmitDrivenBySyntheticSack(test.packets, droppedSeqs); got != test.want {
				t.Fatalf("HasRetransmitDrivenBySyntheticSack = %t, want %t", got, test.want)
			}
		})
	}
}

func TestTcpHarnessFlowTimestampAssertions(t *testing.T) {
	flow := NewFlow("10.0.0.1", "10.0.0.2", 1234)
	packets := []PcapIPv4TCPPacket{
		{
			SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"),
			SrcPort: 40000, DstPort: 1234, Flags: tcpFlagSyn, HasTSOpt: true,
		},
		{
			SrcIP: net.ParseIP("10.0.0.2"), DstIP: net.ParseIP("10.0.0.1"),
			SrcPort: 1234, DstPort: 40000, Flags: tcpFlagSyn | tcpFlagAck,
		},
		{
			SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"),
			SrcPort: 40000, DstPort: 1234, Flags: tcpFlagAck, PayloadLen: 100,
		},
		{
			SrcIP: net.ParseIP("10.0.0.2"), DstIP: net.ParseIP("10.0.0.1"),
			SrcPort: 1234, DstPort: 40000, Flags: tcpFlagAck, HasTSOpt: true,
		},
		{
			SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"),
			SrcPort: 40000, DstPort: 1234, Flags: tcpFlagAck, HasTSOpt: true,
		},
	}

	if got := flow.ServerTimestampCount(packets); got != 1 {
		t.Fatalf("ServerTimestampCount=%d, want 1", got)
	}
	if got := flow.ClientEstablishedTimestampCount(packets); got != 1 {
		t.Fatalf("ClientEstablishedTimestampCount=%d, want 1", got)
	}
}

func TestTcpHarnessScriptStepConstructors(t *testing.T) {
	initial := InitialHolesSackStep(3, 4,
		WaitForDataSegments(6),
		DiscardQueuedAcks(),
		AdvanceScriptToDone())
	if initial.trigger != nfQueueScriptTriggerInitialHolesReady ||
		initial.holeCount != 3 ||
		initial.injectCount != 4 ||
		initial.minDataSegments != 6 ||
		!initial.stopIngressDrops ||
		initial.ackQueueDisposition != nfQueueAckQueueDispositionDiscardQueued ||
		!initial.advanceToDone {
		t.Fatalf("unexpected initial holes step: %+v", initial)
	}

	partial := RetransmitPartialAckStep(2, KeepQueuedAcks())
	if partial.trigger != nfQueueScriptTriggerRetransmitOfDroppedSeqObserved ||
		partial.holeCount != 0 ||
		partial.injectCount != 2 ||
		partial.minDataSegments != 0 ||
		partial.stopIngressDrops ||
		partial.ackQueueDisposition != nfQueueAckQueueDispositionKeepQueued ||
		partial.advanceToDone {
		t.Fatalf("unexpected partial ACK step: %+v", partial)
	}
}

func TestTcpHarnessScriptInitialHolesWaitsForDataSegments(t *testing.T) {
	state := newNFQueueScriptState(NFQueueScript([]uint32{2, 4},
		InitialHolesSackStep(2, 3,
			WaitForDataSegments(6),
			KeepQueuedAcks())))

	state.ApplyEvent(nfQueueScriptEvent{
		Role: nfQueueRoleEgress,
		Packet: testPacket("10.0.0.2", "10.0.0.1", 1234, 40000,
			5000, 1000, 0, tcpFlagAck, 0, time.Time{}),
	})

	events := []nfQueueScriptEvent{
		{Packet: PcapIPv4TCPPacket{Seq: 1000, PayloadLen: 100}},
		{Packet: PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100}, OriginalDrop: true},
		{Packet: PcapIPv4TCPPacket{Seq: 1200, PayloadLen: 100}},
		{Packet: PcapIPv4TCPPacket{Seq: 1300, PayloadLen: 100}, OriginalDrop: true},
		{Packet: PcapIPv4TCPPacket{Seq: 1400, PayloadLen: 100}},
	}
	for _, event := range events {
		action := state.ApplyEvent(event)
		if len(action.Injections) != 0 || action.StopIngressDrops {
			t.Fatalf("script fired before minimum data segments: action=%+v", action)
		}
	}

	action := state.ApplyEvent(nfQueueScriptEvent{
		Packet: PcapIPv4TCPPacket{Seq: 1500, PayloadLen: 100},
	})
	if !action.StopIngressDrops {
		t.Fatal("expected script to stop ingress drops after minimum data segments")
	}
	if len(action.Injections) != 1 {
		t.Fatalf("injection count=%d, want 1", len(action.Injections))
	}

	injection := action.Injections[0]
	if injection.Ack != 1100 || injection.Count != 3 {
		t.Fatalf("unexpected injection ack/count: %+v", injection)
	}
	if len(injection.SackBlocks) != 2 ||
		injection.SackBlocks[0].Left != 1200 ||
		injection.SackBlocks[0].Right != 1300 ||
		injection.SackBlocks[1].Left != 1400 ||
		injection.SackBlocks[1].Right != 1600 {
		t.Fatalf("unexpected SACK blocks: %+v", injection.SackBlocks)
	}
}

func TestTcpHarnessScriptInitialHolesAction(t *testing.T) {
	state := newNFQueueScriptState(NFQueueScript([]uint32{2, 4},
		InitialHolesSackStep(2, 3, KeepQueuedAcks())))

	state.ApplyEvent(nfQueueScriptEvent{
		Role: nfQueueRoleEgress,
		Packet: testPacket("10.0.0.2", "10.0.0.1", 1234, 40000,
			5000, 1000, 0, tcpFlagAck, 0, time.Time{}),
	})

	for _, event := range []nfQueueScriptEvent{
		{Packet: PcapIPv4TCPPacket{Seq: 1000, PayloadLen: 100}},
		{Packet: PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100}, OriginalDrop: true},
		{Packet: PcapIPv4TCPPacket{Seq: 1200, PayloadLen: 100}},
	} {
		state.ApplyEvent(event)
	}

	action := state.ApplyEvent(nfQueueScriptEvent{
		Packet:       PcapIPv4TCPPacket{Seq: 1300, PayloadLen: 100},
		OriginalDrop: true,
	})

	if !action.StopIngressDrops {
		t.Fatal("expected script to stop ingress drops")
	}
	if action.QueueDisposition != nfQueueAckQueueDispositionKeepQueued {
		t.Fatalf("QueueDisposition=%d, want keep queued", action.QueueDisposition)
	}
	if len(action.Injections) != 1 {
		t.Fatalf("injection count=%d, want 1", len(action.Injections))
	}

	injection := action.Injections[0]
	if injection.Ack != 1100 || injection.Count != 3 {
		t.Fatalf("unexpected injection ack/count: %+v", injection)
	}
	if len(injection.SackBlocks) != 1 ||
		injection.SackBlocks[0].Left != 1200 ||
		injection.SackBlocks[0].Right != 1300 {
		t.Fatalf("unexpected SACK blocks: %+v", injection.SackBlocks)
	}

	stats := state.Stats()
	if stats.Stage != NFQueueScriptStageCompleting ||
		stats.OriginalDropCount != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestNFQueueScriptDoneWaitsForPendingActions(t *testing.T) {
	controller := &NFQueueController{script: newNFQueueScriptState(NFQueueScript([]uint32{2, 4},
		InitialHolesSackStep(2, 3, WaitForDataSegments(6), KeepQueuedAcks()),
		RetransmitPartialAckStep(2, DiscardQueuedAcks())))}

	for _, seq := range []uint32{1000, 1100, 1200, 1300, 1400, 1500} {
		packet := PcapIPv4TCPPacket{Seq: seq, PayloadLen: 100}
		if action := controller.onPacket(nfQueueRoleIngress, packet, seq == 1100 || seq == 1300, false); action.hasWork() {
			t.Fatalf("script scheduled work before observing the natural ACK: %+v", action)
		}
	}
	ack := PcapIPv4TCPPacket{Seq: 5000, Ack: 1100, Flags: tcpFlagAck}
	initial := controller.onPacket(nfQueueRoleEgress, ack, false, false)
	if !initial.QueueNaturalAck || len(initial.Injections) != 1 || initial.Injections[0].Count != 3 {
		t.Fatalf("unexpected initial ACK action: %+v", initial)
	}
	controller.recordNaturalAckQueued(ack)
	controller.recordSyntheticAckInjected(initial.Injections[0])

	// The retransmit can trigger the final step while the initial callback is still in flight.
	retransmit := PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100}
	partial := controller.onPacket(nfQueueRoleIngress, retransmit, false, true)
	if len(partial.Injections) != 1 || partial.Injections[0].Count != 2 ||
		partial.QueueDisposition != nfQueueAckQueueDispositionDiscardQueued {
		t.Fatalf("unexpected partial ACK action: %+v", partial)
	}
	if partial.previousAckBurstDone == nil || partial.previousAckBurstDone != initial.ackBurstDone {
		t.Fatal("expected the partial ACK burst to depend on completion of the initial burst")
	}
	if stats, _, err := controller.CurrentSnapshot(); err != nil ||
		stats.Stage != NFQueueScriptStageCompleting || stats.SyntheticAckInjectedCount != 3 {
		t.Fatalf("expected completion pending with just the initial ACKs recorded, got %+v, error %v", stats, err)
	}
	if action := controller.onPacket(nfQueueRoleIngress, retransmit, false, true); action.hasWork() {
		t.Fatalf("script scheduled the final action again: %+v", action)
	}

	controller.completeAction(initial)
	if stats, _, err := controller.CurrentSnapshot(); err != nil || stats.Stage != NFQueueScriptStageCompleting {
		t.Fatalf("expected completion pending while the partial callback is in flight, got %+v, error %v", stats, err)
	}

	controller.recordSyntheticAckInjected(partial.Injections[0])
	controller.recordQueuedAckDiscarded(ack)
	controller.completeAction(partial)
	stats, trace, err := controller.CurrentSnapshot()
	if err != nil || stats.Stage != NFQueueScriptStageDone ||
		stats.SyntheticAckInjectedCount != 5 || stats.QueuedAckDiscardedCount != 1 {
		t.Fatalf("unexpected completed script snapshot: %+v, error %v", stats, err)
	}
	if len(trace) == 0 || trace[len(trace)-1].Kind != NFQueueScriptTraceStageAdvanced ||
		trace[len(trace)-1].Stage != NFQueueScriptStageDone {
		t.Fatalf("expected the completion to be recorded in the trace: %+v", trace)
	}
}

func TestNFQueueAckBurstWaitsForPrevious(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := &NFQueueController{script: newNFQueueScriptState(NFQueueScript(nil))}
		initialDone := make(chan struct{})
		partial := nfQueuePacketAction{
			nfQueueScriptAction:  nfQueueScriptAction{Injections: []nfQueueInjection{{Count: 2}}},
			previousAckBurstDone: initialDone,
		}
		result := make(chan error, 1)
		go func() {
			result <- controller.injectAckBurst(partial)
		}()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("partial ACK burst tried to send before the initial burst finished: %v", err)
		default:
		}

		initialErr := errors.New("initial ACK send failed")
		controller.setError(initialErr)
		close(initialDone)
		if err := <-result; err != initialErr {
			t.Fatalf("partial ACK burst did not propagate the initial send error: %v", err)
		}
	})
}

func TestNFQueueAckGateWaitsForRetransmitAndInitialBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		controller := &NFQueueController{script: newNFQueueScriptState(NFQueueScript([]uint32{2},
			InitialHolesSackStep(1, 3, WaitForDataSegments(3), KeepQueuedAcks()),
			DiscardQueuedAcksOnRetransmitStep()))}
		for _, seq := range []uint32{1000, 1100, 1200} {
			controller.onPacket(nfQueueRoleIngress, PcapIPv4TCPPacket{Seq: seq, PayloadLen: 100}, seq == 1100, false)
		}
		ack := PcapIPv4TCPPacket{Seq: 5000, Ack: 1100, Flags: tcpFlagAck}
		initial := controller.onPacket(nfQueueRoleEgress, ack, false, false)
		if !initial.QueueNaturalAck || len(initial.Injections) != 1 ||
			initial.QueueDisposition != nfQueueAckQueueDispositionKeepQueued {
			t.Fatalf("expected the initial burst to keep natural ACKs gated, got %+v", initial)
		}
		retransmit := PcapIPv4TCPPacket{Seq: 1100, PayloadLen: 100}
		release := controller.onPacket(nfQueueRoleIngress, retransmit, false, true)
		if len(release.Injections) != 0 || release.QueueDisposition != nfQueueAckQueueDispositionDiscardQueued {
			t.Fatalf("expected the retransmit to schedule gate release without injections, got %+v", release)
		}
		prepared := make(chan struct{})
		go func() {
			controller.prepareQueueDisposition(release)
			close(prepared)
		}()
		synctest.Wait()
		if action := controller.onPacket(nfQueueRoleEgress, ack, false, false); action.QueueNaturalAck {
			controller.completeAction(action)
		} else {
			t.Error("ACK gate opened before the initial burst finished")
		}
		controller.completeAction(initial)
		<-prepared
		if action := controller.onPacket(nfQueueRoleEgress, ack, false, false); action.QueueNaturalAck {
			t.Fatal("ACK gate stayed closed after the initial burst finished and a retransmit was observed")
		}
		controller.completeAction(release)
	})
}
