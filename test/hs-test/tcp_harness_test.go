/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

package main

import (
	"slices"
	"strings"
	"time"

	. "fd.io/hs-test/infra"
	tcpharness "fd.io/hs-test/infra/tcpharness"
)

func init() {
	RegisterTcpHarnessTests(
		TcpAppLimitedNoCwndGrowthTest,
		TcpWindowProbeLinuxTest,
		TcpFastRecoverySackSingleLossTest,
		TcpFastRecoveryNoSack5MBLossTest,
		TcpFastRecoveryNoTimestamp5MBLossTest,
		TcpFastRecoveryNoSackNoTimestamp5MBLossTest,
		TcpFastRecoveryLostRetransmitThenRtoTest,
		TcpRackLostRetransmitRecoveryTest,
		TcpTailLossTimerRecoveryTest,
		TcpFastRecoveryTwoHolesPartialAckTest,
		TcpSackScoreboardRobustnessTest,
	)
}

func assertTcpTestEndpointCommandOK(result TcpTestEndpointCommandResult) {
	AssertNil(result.Err, result.Out)
	AssertEqual("ok", strings.TrimSpace(result.Out))
}

func assertTcpTestEndpointCommandOKOrPipeClosed(result TcpTestEndpointCommandResult) {
	if result.Err == nil {
		AssertEqual("ok", strings.TrimSpace(result.Out))
		return
	}

	Log("tcp_test_endpoint client send control exited: %v", result.Err)
	AssertContains(result.Err.Error(), "exit status 141",
		"expected tcp_test_endpoint control to either succeed or exit with SIGPIPE")
}

func tcpHarnessDataSegmentCount(bytes, mss uint64) uint64 {
	AssertGreaterThan(mss, uint64(0), "snd_mss must be known")
	return (bytes + mss - 1) / mss
}

func tcpHarnessDropIndicesForLossPercent(bytes, mss uint64, lossPercent uint64) []uint32 {
	AssertGreaterThan(lossPercent, uint64(0), "loss percent must be non-zero")

	segmentCount := tcpHarnessDataSegmentCount(bytes, mss)
	dropCount := segmentCount * lossPercent / 100
	if dropCount == 0 {
		dropCount = 1
	}
	if dropCount > segmentCount {
		dropCount = segmentCount
	}

	step := segmentCount / (dropCount + 1)
	if step == 0 {
		step = 1
	}

	indices := make([]uint32, 0, dropCount)
	var last uint64
	for i := uint64(1); i <= dropCount; i++ {
		index := i * step
		if index <= last {
			index = last + 1
		}
		if index > segmentCount {
			break
		}
		indices = append(indices, uint32(index))
		last = index
	}
	return indices
}

func TcpAppLimitedNoCwndGrowthTest(s *TcpHarnessSuite) {
	const (
		appLimitedBursts = 32
		bulkSendSegments = 64
		ioTimeout        = 10 * time.Second
	)

	var (
		initialStats   TcpHarnessClientSessionStats
		drainedStats   TcpHarnessClientSessionStats
		grownStats     TcpHarnessClientSessionStats
		serverStats    TcpTestEndpointStats
		clientStats    TcpTestEndpointStats
		peerClosed     TcpTestEndpointStats
		sendHandle     TcpHarnessSendHandle
		sendResult     TcpTestEndpointCommandResult
		totalSendBytes uint64
	)

	defer s.StopTcpTestEndpoints()
	// Once its quickack budget is spent, the server delays the ack of a lone full-sized segment
	// without psh, so app-limited rtt samples would grow to the delayed ack timeout. The bulk
	// flight, paced against that rtt, could then never use enough of cwnd to grow it.
	state := RunTcpHarnessScenario(s,
		EnableServerQuickAck(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, func(stats TcpHarnessClientSessionStats) bool {
			return stats.SndMss > 0 && stats.Cwnd > 2*stats.SndMss && stats.FlightSize == 0
		}, &initialStats),
	)
	defer state.Close()

	burstBytes := initialStats.SndMss
	for range appLimitedBursts {
		totalSendBytes += burstBytes
		RunTcpHarnessScenarioOnState(s, state,
			StartClientSend(burstBytes, &sendHandle),
			WaitServerStats(ioTimeout, BytesReadExactly(totalSendBytes), &serverStats),
			WaitClientSend(&sendHandle, ioTimeout, &sendResult),
			WaitClientSessionStats(ioTimeout, func(stats TcpHarnessClientSessionStats) bool {
				return stats.Cwnd > 0 && stats.FlightSize == 0
			}, &drainedStats),
		)
		assertTcpTestEndpointCommandOK(sendResult)
	}

	Log("app-limited cwnd: initial=%d final=%d", initialStats.Cwnd, drainedStats.Cwnd)
	AssertEqual(initialStats.Cwnd, drainedStats.Cwnd,
		"cwnd must not grow across drained app-limited flights")
	AssertEqual(uint64(0), drainedStats.RetransmitSegsCount,
		"app-limited flights must complete without retransmission")

	bulkSendBytes := uint64(bulkSendSegments) * initialStats.SndMss
	totalSendBytes += bulkSendBytes
	RunTcpHarnessScenarioOnState(s, state,
		StartClientSend(bulkSendBytes, &sendHandle),
		WaitServerStats(ioTimeout, BytesReadExactly(totalSendBytes), &serverStats),
		WaitClientSend(&sendHandle, ioTimeout, &sendResult),
		WaitClientSessionStats(ioTimeout, func(stats TcpHarnessClientSessionStats) bool {
			return stats.FlightSize == 0
		}, &grownStats),
		WaitClientStats(5*time.Second, BytesSentExactly(totalSendBytes), &clientStats),
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
	)

	assertTcpTestEndpointCommandOK(sendResult)
	AssertEqual(totalSendBytes, serverStats.BytesRead)
	AssertEqual(totalSendBytes, clientStats.BytesSent)
	AssertEqual(true, peerClosed.PeerClosed)
	Log("cwnd-limited growth: before=%d after=%d", drainedStats.Cwnd, grownStats.Cwnd)
	AssertEqual(drainedStats.RetransmitSegsCount, grownStats.RetransmitSegsCount,
		"bulk cwnd-growth control must complete without retransmission")
	AssertGreaterThan(grownStats.Cwnd, drainedStats.Cwnd,
		"cwnd must grow across a loss-free cwnd-limited transfer")
}

type tcpHarnessLargeLossConfig struct {
	SendBytes    uint64
	LossPercent  uint64
	NoSack       bool
	NoTimestamps bool
}

func TcpWindowProbeLinuxTest(s *TcpHarnessSuite) {
	const (
		sendBytes              = 256 << 10
		acceptTimeout          = 10 * time.Second
		persistTimeout         = 20 * time.Second
		pausedStatsTimeout     = 5 * time.Second
		finalServerReadTimeout = 20 * time.Second
	)

	var (
		serverStats      TcpTestEndpointStats
		finalServerStats TcpTestEndpointStats
		persistStats     TcpHarnessClientSessionStats
		sendHandle       TcpHarnessSendHandle
		sendResult       TcpTestEndpointCommandResult
		packets          []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()

	state := RunTcpHarnessScenario(s,
		StartClientPcap(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{
			Port:        s.Ports.Port1,
			ReceiveBuf:  4096,
			WindowClamp: 1024,
			PauseRead:   true,
		}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		WaitServerStats(acceptTimeout, IsAccepted, &serverStats),
		StartClientSend(sendBytes, &sendHandle),
		WaitClientSessionStats(persistTimeout, HasRtoBackoffAtLeast(1), &persistStats),
		WaitServerStats(pausedStatsTimeout, BytesReadExactly(0), &serverStats),
		ServerCtl(TcpTestEndpointCtlResumeRead),
		WaitClientSend(&sendHandle, 20*time.Second, &sendResult),
		CloseTcpTestEndpointClient(),
		WaitServerStats(finalServerReadTimeout,
			PeerClosedAndBytesReadExactly(sendBytes), &finalServerStats),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)
	defer state.Close()

	AssertEqual(uint64(0), serverStats.BytesRead, "server should still be paused with no app reads")
	AssertGreaterEqual(persistStats.RtoBackoffCount, uint64(1))
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(uint64(sendBytes), finalServerStats.BytesRead)

	s.LogTcpTestEndpointLogs()

	AssertEqual(true, s.ClientServerFlow().HasOldSeqAckOnlyProbe(packets),
		"expected an old-seq ACK-only window probe in client VPP pcap")
}

func TcpFastRecoverySackSingleLossTest(s *TcpHarnessSuite) {
	const sendBytes = 64 << 10
	dropDataPacketIndices := []uint32{6}

	var (
		serverStats  TcpTestEndpointStats
		clientStats  TcpTestEndpointStats
		peerClosed   TcpTestEndpointStats
		nfQueueStats tcpharness.NFQueueStats
		sendHandle   TcpHarnessSendHandle
		sendResult   TcpTestEndpointCommandResult
		packets      []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()
	state := RunTcpHarnessScenario(s,
		StartClientPcap(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		EnableServerNFQueue(tcpharness.NFQueueConfig{DropDataPacketIndices: dropDataPacketIndices}),
		StartClientSend(sendBytes, &sendHandle),
		WaitServerNFQueueDrops(10*time.Second, uint32(len(dropDataPacketIndices))),
		StopServerNFQueueDrops(),
		WaitServerNFQueueRetransmits(10*time.Second, uint32(len(dropDataPacketIndices)),
			&nfQueueStats),
		DisableServerNFQueue(),
		WaitServerStats(10*time.Second, BytesReadExactly(sendBytes), &serverStats),
		WaitClientSend(&sendHandle, 10*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(sendBytes), &clientStats),
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)
	defer state.Close()
	AssertEqual(uint64(sendBytes), serverStats.BytesRead)
	AssertEqual(true, peerClosed.PeerClosed)

	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(uint64(sendBytes), clientStats.BytesSent)

	s.LogTcpTestEndpointLogs()

	flow := s.ClientServerFlow()
	sackCount := flow.ServerSackCount(packets)
	AssertGreaterEqual(sackCount, 1, "expected Linux receiver to send at least one SACK")
	AssertGreaterEqual(nfQueueStats.RetransmitCount, uint32(len(dropDataPacketIndices)),
		"expected NFQUEUE monitor to observe retransmission of dropped data")
}

func runTcpHarnessLargeLossTest(s *TcpHarnessSuite, cfg tcpHarnessLargeLossConfig) {
	var (
		mssStats              TcpHarnessClientSessionStats
		serverStats           TcpTestEndpointStats
		clientStats           TcpTestEndpointStats
		peerClosed            TcpTestEndpointStats
		sessionStats          TcpHarnessClientSessionStats
		nfQueueStats          tcpharness.NFQueueStats
		synRewriteStats       tcpharness.NFQueueStats
		sendHandle            TcpHarnessSendHandle
		sendResult            TcpTestEndpointCommandResult
		packets               []tcpharness.PcapIPv4TCPPacket
		dropDataPacketIndices []uint32
	)

	defer s.StopTcpTestEndpoints()
	actions := []TcpHarnessAction{
		StartClientPcap(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
	}
	if cfg.NoSack || cfg.NoTimestamps {
		actions = append(actions,
			EnableServerSynOptionRewrite(tcpharness.SynOptionRewriteConfig{
				StripSackPermitted:    cfg.NoSack,
				StripTimestamps:       cfg.NoTimestamps,
				StopAfterFirstRewrite: true,
			}),
			StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
			WaitServerSynOptionRewrite(5*time.Second, 1, &synRewriteStats),
			DisableServerNFQueue(),
		)
	} else {
		actions = append(actions, StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}))
	}
	actions = append(actions,
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, HasSndMss, &mssStats),
	)

	state := RunTcpHarnessScenario(s, actions...)
	defer state.Close()
	if cfg.NoSack || cfg.NoTimestamps {
		AssertEqual(uint32(1), synRewriteStats.SynRewriteCount,
			"expected exactly one rewritten client SYN")
	}

	dropDataPacketIndices = tcpHarnessDropIndicesForLossPercent(
		cfg.SendBytes, mssStats.SndMss, cfg.LossPercent)
	Log("configured %d%% loss for %d bytes: dropping %d of %d data segments at indices %v",
		cfg.LossPercent, cfg.SendBytes, len(dropDataPacketIndices),
		tcpHarnessDataSegmentCount(cfg.SendBytes, mssStats.SndMss), dropDataPacketIndices)

	RunTcpHarnessScenarioOnState(s, state,
		EnableServerNFQueue(tcpharness.NFQueueConfig{DropDataPacketIndices: dropDataPacketIndices}),
		StartClientSend(cfg.SendBytes, &sendHandle),
		WaitServerNFQueueDrops(60*time.Second, uint32(len(dropDataPacketIndices))),
		StopServerNFQueueDrops(),
		WaitServerNFQueueRetransmits(60*time.Second, uint32(len(dropDataPacketIndices)),
			&nfQueueStats),
		DisableServerNFQueue(),
		WaitClientSessionStats(60*time.Second, HasFastRecovery(uint64(len(dropDataPacketIndices))),
			&sessionStats),
		WaitServerStats(60*time.Second, BytesReadExactly(cfg.SendBytes), &serverStats),
		WaitClientSend(&sendHandle, 60*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(cfg.SendBytes), &clientStats),
	)
	sessionStats = s.ClientVppSessionStatsGet()

	RunTcpHarnessScenarioOnState(s, state,
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)

	AssertEqual(cfg.SendBytes, serverStats.BytesRead)
	AssertEqual(true, peerClosed.PeerClosed)
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(cfg.SendBytes, clientStats.BytesSent)
	Log(sessionStats.Output)

	s.LogTcpTestEndpointLogs()

	flow := s.ClientServerFlow()
	if cfg.NoSack {
		AssertEqual(0, flow.ServerSackCount(packets),
			"expected no server SACK blocks when peer SACK support is disabled")
	} else {
		AssertGreaterEqual(flow.ServerSackCount(packets), 1,
			"expected Linux receiver to send at least one SACK")
	}
	if cfg.NoTimestamps {
		AssertEqual(0, flow.ServerTimestampCount(packets),
			"expected no timestamp options from server after peer omitted them")
		AssertEqual(0, flow.ClientEstablishedTimestampCount(packets),
			"expected VPP to stop sending timestamp options after peer omitted them")
	}
	AssertGreaterEqual(nfQueueStats.RetransmitCount, uint32(len(dropDataPacketIndices)),
		"expected NFQUEUE monitor to observe retransmissions of dropped data")
	AssertGreaterEqual(sessionStats.FastRecoveryCount, uint64(1),
		"expected client VPP session stats to use fast recovery without SACK")
	AssertGreaterEqual(sessionStats.RetransmitSegsCount, uint64(len(dropDataPacketIndices)),
		"expected client VPP session stats to account for dropped segment retransmissions")
	if cfg.NoSack {
		AssertEqual(uint64(0), sessionStats.SackedBytes,
			"expected client VPP session stats to avoid SACK accounting")
		AssertEqual(uint64(0), sessionStats.ScoreboardHoleCount,
			"expected client VPP session stats to avoid SACK scoreboard holes")
	}
}

func TcpFastRecoveryNoSack5MBLossTest(s *TcpHarnessSuite) {
	runTcpHarnessLargeLossTest(s, tcpHarnessLargeLossConfig{
		SendBytes:   5 << 20,
		LossPercent: 1,
		NoSack:      true,
	})
}

func TcpFastRecoveryNoTimestamp5MBLossTest(s *TcpHarnessSuite) {
	runTcpHarnessLargeLossTest(s, tcpHarnessLargeLossConfig{
		SendBytes:    5 << 20,
		LossPercent:  1,
		NoTimestamps: true,
	})
}

func TcpFastRecoveryNoSackNoTimestamp5MBLossTest(s *TcpHarnessSuite) {
	runTcpHarnessLargeLossTest(s, tcpHarnessLargeLossConfig{
		SendBytes:    5 << 20,
		LossPercent:  1,
		NoSack:       true,
		NoTimestamps: true,
	})
}

func TcpFastRecoveryLostRetransmitThenRtoTest(s *TcpHarnessSuite) {
	dropDataPacketIndices := []uint32{2}

	var (
		mssStats           TcpHarnessClientSessionStats
		serverStats        TcpTestEndpointStats
		clientStats        TcpTestEndpointStats
		peerClosed         TcpTestEndpointStats
		sessionStats       TcpHarnessClientSessionStats
		nfQueueStats       tcpharness.NFQueueStats
		finalSessionOutput string
		sendHandle         TcpHarnessSendHandle
		sendResult         TcpTestEndpointCommandResult
		packets            []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()

	state := RunTcpHarnessScenario(s,
		StartClientPcap(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, HasSndMss, &mssStats),
	)

	sendBytes := 5 * mssStats.SndMss

	RunTcpHarnessScenarioOnState(s, state,
		EnableServerNFQueue(tcpharness.NFQueueConfig{
			DropDataPacketIndices: dropDataPacketIndices,
			DropRetransmitCount:   1,
		}),
		StartClientSend(sendBytes, &sendHandle),
		WaitServerNFQueueDrops(20*time.Second, 2),
		StopServerNFQueueDrops(),
		WaitServerNFQueueRetransmits(20*time.Second, 2, &nfQueueStats),
		DisableServerNFQueue(),
		WaitClientSessionStats(20*time.Second, HasFastAndTimerRecovery(2), &sessionStats),
		WaitServerStats(20*time.Second, BytesReadExactly(sendBytes), &serverStats),
		WaitClientSend(&sendHandle, 20*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(sendBytes), &clientStats),
	)

	RunTcpHarnessScenarioOnState(s, state,
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)
	defer state.Close()

	finalSessionOutput = s.ShowClientVppSessions(2)

	AssertEqual(uint64(sendBytes), serverStats.BytesRead)
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(uint64(sendBytes), clientStats.BytesSent)
	AssertEqual(true, peerClosed.PeerClosed)
	Log(sessionStats.Output)
	Log("final client show session verbose 2:\n%s", finalSessionOutput)

	s.LogTcpTestEndpointLogs()

	flow := s.ClientServerFlow()
	sackCount := flow.ServerSackCount(packets)
	AssertGreaterEqual(sackCount, 1, "expected Linux receiver to send at least one SACK")
	AssertGreaterEqual(nfQueueStats.RetransmitCount, uint32(2),
		"expected NFQUEUE monitor to observe fast and timer retransmissions")
	AssertGreaterEqual(sessionStats.FastRecoveryCount, uint64(1),
		"expected client VPP session stats to record fast recovery")
	AssertGreaterEqual(sessionStats.TimerRecoveryCount, uint64(1),
		"expected client VPP session stats to record timer recovery")
	AssertGreaterEqual(sessionStats.RetransmitSegsCount, uint64(2),
		"expected client VPP session stats to record both fast and timer retransmissions")
}

func TcpTailLossTimerRecoveryTest(s *TcpHarnessSuite) {
	dropDataPacketIndices := []uint32{1}
	var (
		mssStats      TcpHarnessClientSessionStats
		serverStats   TcpTestEndpointStats
		clientStats   TcpTestEndpointStats
		peerClosed    TcpTestEndpointStats
		sessionStats  TcpHarnessClientSessionStats
		nfQueueStats  tcpharness.NFQueueStats
		initialSend   TcpHarnessSendHandle
		sendHandle    TcpHarnessSendHandle
		initialResult TcpTestEndpointCommandResult
		sendResult    TcpTestEndpointCommandResult
		packets       []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()

	state := RunTcpHarnessScenario(s,
		StartClientPcap(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, HasSndMss, &mssStats),
	)
	defer state.Close()

	mss := mssStats.SndMss
	initialBytes := 9 * mss
	sendBytes := 10 * mss

	RunTcpHarnessScenarioOnState(s, state,
		StartClientSend(initialBytes, &initialSend),
		WaitServerStats(10*time.Second, BytesReadExactly(initialBytes), &serverStats),
		WaitClientSend(&initialSend, 10*time.Second, &initialResult),
		EnableServerNFQueue(tcpharness.NFQueueConfig{DropDataPacketIndices: dropDataPacketIndices}),
		StartClientSend(mss, &sendHandle),
		WaitServerNFQueueDrops(10*time.Second, uint32(len(dropDataPacketIndices))),
		StopServerNFQueueDrops(),
		WaitServerNFQueueRetransmits(20*time.Second, uint32(len(dropDataPacketIndices)),
			&nfQueueStats),
		DisableServerNFQueue(),
		WaitClientSessionStats(20*time.Second, HasTimerRecoveryOnly(1), &sessionStats),
		WaitServerStats(20*time.Second, BytesReadExactly(sendBytes), &serverStats),
		WaitClientSend(&sendHandle, 20*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(sendBytes), &clientStats),
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)

	AssertEqual(sendBytes, serverStats.BytesRead)
	assertTcpTestEndpointCommandOKOrPipeClosed(initialResult)
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(sendBytes, clientStats.BytesSent)
	AssertEqual(true, peerClosed.PeerClosed)
	Log(sessionStats.Output)

	s.LogTcpTestEndpointLogs()

	sackCount := s.ClientServerFlow().ServerSackCount(packets)
	AssertEqual(0, sackCount, "expected no SACKs for pure tail-loss timer recovery")
	AssertGreaterEqual(nfQueueStats.RetransmitCount, uint32(len(dropDataPacketIndices)),
		"expected NFQUEUE monitor to observe retransmission of dropped tail data")
	AssertEqual(uint64(0), sessionStats.FastRecoveryCount,
		"expected client VPP session stats to avoid fast recovery")
	AssertGreaterEqual(sessionStats.TimerRecoveryCount, uint64(1),
		"expected client VPP session stats to record timer recovery")
	AssertGreaterEqual(sessionStats.RetransmitSegsCount, uint64(1),
		"expected client VPP session stats to record retransmissions")
}

// TcpRackLostRetransmitRecoveryTest verifies recovery of a lost retransmission without RTO.
func TcpRackLostRetransmitRecoveryTest(s *TcpHarnessSuite) {
	// Drop the 5th of the 10 initial segments. Three SACKed above it mark it lost on the ack,
	// with no reorder window, and the SACKs after that let new data follow the fast retransmit.
	// The SACKs of that data then show the dropped retransmit lost. With fewer, the reorder
	// timer can start recovery before new data went out, with room only for the fast
	// retransmit, so the rto recovers it.
	dropDataPacketIndices := []uint32{5}

	var (
		mssStats           TcpHarnessClientSessionStats
		serverStats        TcpTestEndpointStats
		clientStats        TcpTestEndpointStats
		peerClosed         TcpTestEndpointStats
		sessionStats       TcpHarnessClientSessionStats
		nfQueueStats       tcpharness.NFQueueStats
		finalSessionOutput string
		sendHandle         TcpHarnessSendHandle
		sendResult         TcpTestEndpointCommandResult
		packets            []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()

	state := RunTcpHarnessScenario(s,
		StartClientPcap(),
		EnableClientRack(),
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, HasSndMss, &mssStats),
	)
	defer state.Close()

	sendBytes := 64 * mssStats.SndMss

	RunTcpHarnessScenarioOnState(s, state,
		EnableServerNFQueue(tcpharness.NFQueueConfig{
			DropDataPacketIndices: dropDataPacketIndices,
			DropRetransmitCount:   1,
		}),
		StartClientSend(sendBytes, &sendHandle),
		WaitServerNFQueueDrops(20*time.Second, 2),
		StopServerNFQueueDrops(),
		WaitServerNFQueueRetransmits(20*time.Second, 2, &nfQueueStats),
		DisableServerNFQueue(),
		WaitServerStats(30*time.Second, BytesReadExactly(sendBytes), &serverStats),
		WaitClientSend(&sendHandle, 30*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(sendBytes), &clientStats),
	)

	sessionStats = s.ClientVppSessionStatsGet()

	RunTcpHarnessScenarioOnState(s, state,
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)

	finalSessionOutput = s.ShowClientVppSessions(2)

	AssertEqual(sendBytes, serverStats.BytesRead)
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(sendBytes, clientStats.BytesSent)
	AssertEqual(true, peerClosed.PeerClosed)
	Log(sessionStats.Output)
	Log("final client show session verbose 2:\n%s", finalSessionOutput)

	s.LogTcpTestEndpointLogs()

	flow := s.ClientServerFlow()
	AssertGreaterEqual(flow.ServerSackCount(packets), 1,
		"expected the Linux receiver to SACK data above the hole")
	AssertGreaterEqual(nfQueueStats.RetransmitCount, uint32(2),
		"expected NFQUEUE monitor to observe the dropped segment retransmitted twice")
	AssertGreaterEqual(sessionStats.FastRecoveryCount, uint64(1),
		"expected RACK loss to enter (fast) recovery")
	AssertEqual(uint64(0), sessionStats.TimerRecoveryCount,
		"expected RACK to recover the lost retransmit without an RTO")
	AssertGreaterEqual(sessionStats.RetransmitSegsCount, uint64(2),
		"expected both the original drop and the lost retransmit to be re-sent")
}

func TcpFastRecoveryTwoHolesPartialAckTest(s *TcpHarnessSuite) {
	/* Six segments with drops 2 and 4 leave three segments SACKed above
	 * the first hole, enough to mark it lost and enter fast recovery.
	 */
	const (
		controlledDataSegments = 6
		initialAckCount        = 3
		partialAckCount        = 2
	)
	Log(s.Containers.ClientVpp.VppInstance.Vppctl(
		"set tcp initial-cwnd-multiplier %d", controlledDataSegments))

	dropDataPacketIndices := []uint32{2, 4}
	scriptCfg := tcpharness.NFQueueScript(dropDataPacketIndices,
		tcpharness.InitialHolesSackStep(len(dropDataPacketIndices), initialAckCount,
			tcpharness.WaitForDataSegments(controlledDataSegments),
			tcpharness.KeepQueuedAcks()),
		tcpharness.RetransmitPartialAckStep(partialAckCount,
			tcpharness.DiscardQueuedAcks(),
			tcpharness.AdvanceScriptToDone()))
	var (
		mssStats     TcpHarnessClientSessionStats
		warmupStats  TcpHarnessClientSessionStats
		serverStats  TcpTestEndpointStats
		clientStats  TcpTestEndpointStats
		peerClosed   TcpTestEndpointStats
		sessionStats TcpHarnessClientSessionStats
		scriptStats  tcpharness.NFQueueScriptStats
		scriptTrace  []tcpharness.NFQueueScriptTraceEntry
		warmupHandle TcpHarnessSendHandle
		sendHandle   TcpHarnessSendHandle
		warmupResult TcpTestEndpointCommandResult
		sendResult   TcpTestEndpointCommandResult
		packets      []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()

	state := RunTcpHarnessScenario(s,
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		StartClientPcap(),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, HasSndMss, &mssStats),
	)
	defer state.Close()

	warmupBytes := 2 * mssStats.SndMss
	controlledBytes := controlledDataSegments * mssStats.SndMss
	sendBytes := warmupBytes + controlledBytes

	RunTcpHarnessScenarioOnState(s, state,
		StartClientSend(warmupBytes, &warmupHandle),
		WaitServerStats(10*time.Second, BytesReadExactly(warmupBytes), &serverStats),
		WaitClientSend(&warmupHandle, 10*time.Second, &warmupResult),
		WaitClientSessionStats(10*time.Second, func(stats TcpHarnessClientSessionStats) bool {
			return stats.SndUna == warmupBytes+1 && stats.Cwnd >= controlledBytes
		}, &warmupStats),
		EnableServerNFQueueScript(scriptCfg),
		StartClientSend(controlledBytes, &sendHandle),
		WaitServerNFQueueScriptDone(10*time.Second, nil, nil),
	)

	RunTcpHarnessScenarioOnState(s, state,
		WaitClientSessionStats(20*time.Second, HasFastRecoveryOnly(2), &sessionStats),
		WaitServerStats(20*time.Second, BytesReadExactly(sendBytes), &serverStats),
		WaitClientSend(&sendHandle, 20*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(sendBytes), &clientStats),
		// Wait for the cumulative ACK before checking for a late RTO and closing NFQUEUE.
		WaitClientSessionStats(5*time.Second, func(stats TcpHarnessClientSessionStats) bool {
			return stats.SndUna == warmupStats.SndUna+controlledBytes
		}, &sessionStats),
		DisableServerNFQueueScript(&scriptStats, &scriptTrace),
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)

	AssertEqual(sendBytes, serverStats.BytesRead)
	assertTcpTestEndpointCommandOKOrPipeClosed(warmupResult)
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(sendBytes, clientStats.BytesSent)
	AssertEqual(true, peerClosed.PeerClosed)
	AssertEqual(tcpharness.NFQueueScriptStageDone, scriptStats.Stage,
		"expected scripted NFQUEUE controller to reach Done")
	AssertEqual(uint64(len(dropDataPacketIndices)), scriptStats.OriginalDropCount,
		"expected scripted NFQUEUE controller to record each planned original drop")
	AssertEqual(uint64(initialAckCount+partialAckCount), scriptStats.SyntheticAckInjectedCount,
		"expected scripted NFQUEUE controller to inject the initial and partial ACK/SACK sequence")
	AssertGreaterEqual(scriptStats.NaturalAckQueuedCount, uint64(1),
		"expected scripted NFQUEUE controller to queue at least one natural Linux ACK")
	AssertGreaterEqual(scriptStats.RetransmitTriggerCount, uint64(1),
		"expected scripted NFQUEUE controller to observe a retransmit trigger for the partial ACK step")
	AssertEmpty(scriptStats.LastErrorText,
		"expected scripted NFQUEUE controller to avoid internal errors")
	Log(sessionStats.Output)
	s.LogServerNFQueueScriptSnapshot(scriptStats, scriptTrace)

	s.LogTcpTestEndpointLogs()

	flow := s.ClientServerFlow()
	holes := scriptStats.ResolvedDroppedSeqs
	AssertEqual(2, len(holes), "expected the script to resolve both dropped sequences")
	expectedAcks := slices.Repeat(holes[:1], initialAckCount)
	expectedAcks = append(expectedAcks, slices.Repeat(holes[1:], partialAckCount)...)
	AssertEqual(expectedAcks, flow.ServerSyntheticAckNumbers(packets),
		"expected the full initial ACK burst before the partial ACK burst in the client capture")
	sackCount := flow.ServerSackCount(packets)
	AssertGreaterEqual(sackCount, 2, "expected crafted or Linux receiver SACKs across the two holes")
	AssertEqual(true, flow.HasPartialServerSackAck(packets),
		"expected a partial ACK while another SACKed hole remained")
	AssertGreaterEqual(sessionStats.FastRecoveryCount, uint64(1),
		"expected client VPP session stats to use fast recovery")
	AssertEqual(uint64(0), sessionStats.TimerRecoveryCount,
		"expected client VPP session stats to avoid timer recovery")
	AssertGreaterEqual(sessionStats.RetransmitSegsCount, uint64(2),
		"expected client VPP session stats to retransmit at least two segments")
}

func TcpSackScoreboardRobustnessTest(s *TcpHarnessSuite) {
	/* Seven segments produce three SACK blocks for drops 2, 4 and 6
	 * without waiting for sender RTO to release more data.
	 */
	const controlledDataSegments = 7
	Log(s.Containers.ClientVpp.VppInstance.Vppctl(
		"set tcp initial-cwnd-multiplier %d", controlledDataSegments))

	dropDataPacketIndices := []uint32{2, 4, 6}

	scriptCfg := tcpharness.NFQueueScript(dropDataPacketIndices,
		tcpharness.InitialHolesSackStep(len(dropDataPacketIndices), 3,
			tcpharness.WaitForDataSegments(controlledDataSegments),
			tcpharness.KeepQueuedAcks()),
		tcpharness.DiscardQueuedAcksOnRetransmitStep())
	var (
		mssStats     TcpHarnessClientSessionStats
		warmupStats  TcpHarnessClientSessionStats
		serverStats  TcpTestEndpointStats
		clientStats  TcpTestEndpointStats
		peerClosed   TcpTestEndpointStats
		sessionStats TcpHarnessClientSessionStats
		finalStats   TcpHarnessClientSessionStats
		scriptStats  tcpharness.NFQueueScriptStats
		scriptTrace  []tcpharness.NFQueueScriptTraceEntry
		warmupHandle TcpHarnessSendHandle
		sendHandle   TcpHarnessSendHandle
		warmupResult TcpTestEndpointCommandResult
		sendResult   TcpTestEndpointCommandResult
		packets      []tcpharness.PcapIPv4TCPPacket
	)

	defer s.StopTcpTestEndpoints()

	state := RunTcpHarnessScenario(s,
		StartTcpTestEndpointServer(TcpTestEndpointServerConfig{Port: s.Ports.Port1}),
		StartTcpTestEndpointClient(TcpTestEndpointClientConfig{}),
		StartClientPcap(),
		WaitServerStats(5*time.Second, IsAccepted, &serverStats),
		WaitClientSessionStats(5*time.Second, HasSndMss, &mssStats),
	)
	defer state.Close()

	warmupBytes := 4 * mssStats.SndMss
	controlledBytes := controlledDataSegments * mssStats.SndMss
	sendBytes := warmupBytes + controlledBytes

	RunTcpHarnessScenarioOnState(s, state,
		StartClientSend(warmupBytes, &warmupHandle),
		WaitServerStats(10*time.Second, BytesReadExactly(warmupBytes), &serverStats),
		WaitClientSend(&warmupHandle, 10*time.Second, &warmupResult),
		WaitClientSessionStats(10*time.Second, func(stats TcpHarnessClientSessionStats) bool {
			// The SYN consumes the first sequence number in relative snd_una.
			return stats.SndUna == warmupBytes+1 && stats.Cwnd >= controlledBytes
		}, &warmupStats),
		EnableServerNFQueueScript(scriptCfg),
		StartClientSend(controlledBytes, &sendHandle),
		WaitServerNFQueueScriptStats(10*time.Second, func(stats tcpharness.NFQueueScriptStats) bool {
			return stats.Stage == tcpharness.NFQueueScriptStageDone &&
				stats.AcceptedRetransmitCount >= 1
		}, nil, nil),
	)

	RunTcpHarnessScenarioOnState(s, state,
		WaitClientSessionStats(10*time.Second, func(stats TcpHarnessClientSessionStats) bool {
			return stats.FastRecoveryCount > warmupStats.FastRecoveryCount &&
				stats.RetransmitSegsCount > warmupStats.RetransmitSegsCount
		}, &sessionStats),
		WaitServerStats(20*time.Second, BytesReadExactly(sendBytes), &serverStats),
		WaitClientSend(&sendHandle, 20*time.Second, &sendResult),
		WaitClientStats(5*time.Second, BytesSentExactly(sendBytes), &clientStats),
		WaitClientSessionStats(10*time.Second, func(stats TcpHarnessClientSessionStats) bool {
			return stats.SndUna == warmupStats.SndUna+controlledBytes
		}, &finalStats),
		// Keep NFQUEUE serving retransmissions and ACKs through the end of the transfer.
		DisableServerNFQueueScript(&scriptStats, &scriptTrace),
	)

	RunTcpHarnessScenarioOnState(s, state,
		CloseTcpTestEndpointClient(),
		WaitServerStats(5*time.Second, IsPeerClosed, &peerClosed),
		StopClientPcap(),
		ReadClientPcap(&packets),
	)

	AssertEqual(sendBytes, serverStats.BytesRead)
	assertTcpTestEndpointCommandOKOrPipeClosed(warmupResult)
	assertTcpTestEndpointCommandOKOrPipeClosed(sendResult)
	AssertEqual(sendBytes, clientStats.BytesSent)
	AssertEqual(true, peerClosed.PeerClosed)
	AssertEqual(tcpharness.NFQueueScriptStageDone, scriptStats.Stage,
		"expected scripted NFQUEUE controller to reach Done")
	AssertEqual(uint64(len(dropDataPacketIndices)), scriptStats.OriginalDropCount,
		"expected scripted NFQUEUE controller to record each planned original drop")
	AssertEqual(uint64(3), scriptStats.SyntheticAckInjectedCount,
		"expected scripted NFQUEUE controller to inject the scoreboard-driving ACK/SACK sequence")
	AssertGreaterEqual(scriptStats.NaturalAckQueuedCount, uint64(1),
		"expected scripted NFQUEUE controller to queue at least one natural Linux ACK")
	AssertEmpty(scriptStats.LastErrorText,
		"expected scripted NFQUEUE controller to avoid internal errors")
	Log(sessionStats.Output)
	Log("client session after the final ACK:\n%s", finalStats.Output)
	s.LogServerNFQueueScriptSnapshot(scriptStats, scriptTrace)

	s.LogTcpTestEndpointLogs()

	flow := s.ClientServerFlow()
	AssertEqual(scriptStats.SyntheticAckInjectedCount, uint64(len(flow.ServerSyntheticAckNumbers(packets))),
		"expected all scripted ACKs to reach the client capture")
	sackCount := flow.ServerSackCount(packets)
	AssertGreaterEqual(sackCount, 2, "expected crafted or Linux receiver SACKs for scoreboard stress")
	AssertEqual(len(dropDataPacketIndices), len(scriptStats.ResolvedDroppedSeqs),
		"expected the script to resolve all dropped sequences")
	AssertEqual(true, flow.HasRetransmitDrivenBySyntheticSack(packets, scriptStats.ResolvedDroppedSeqs),
		"expected the crafted multi-block SACK to precede the first retransmit without natural loss feedback")
	AssertEqual(warmupStats.TimerRecoveryCount, finalStats.TimerRecoveryCount,
		"expected the controlled data to be fully acknowledged without timer recovery")
	AssertGreaterEqual(scriptStats.AcceptedRetransmitCount, uint64(1),
		"expected NFQUEUE to accept a retransmission after the scoreboard-driving SACK")
	AssertGreaterEqual(sessionStats.FastRecoveryCount, uint64(1),
		"expected client VPP session stats to record fast recovery")
	AssertGreaterEqual(sessionStats.RetransmitSegsCount, uint64(1),
		"expected client VPP session stats to record retransmissions")
	AssertEqual(false, sessionStats.IsReneging,
		"expected client VPP session stats to avoid SACK reneging")
}
