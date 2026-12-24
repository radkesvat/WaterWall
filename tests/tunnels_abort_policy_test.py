#!/usr/bin/env python3
"""Category-D hard-abort source policy checker for tunnels and shared guards.

Every Category-D site is identified by (relative source path, exact function name) and never by a
line number: line proximity let a neighbouring abort satisfy a candidate whose own abort had been
deleted.

Check the diagnostic operation and terminal call together in masked C source.
Changing message text is harmless. Actual write-through and process exit are
covered by native fixtures.

Usage:     python3 tests/tunnels_abort_policy_test.py [--mutation-test|-m] CTest:
waterwall.tunnels_abort_policy_test."""
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest.source_policy import _call_re, _CALL_PATTERNS, analyze, count_calls, line_of, resolve_function

# Root repository directory
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# Total number of audited Category-D conversions. The manifest must account for
# every one of them.
EXPECTED_TOTAL_ABORTS = 206


# ---------------------------------------------------------------------------
# Lexical C scanning
# ---------------------------------------------------------------------------

_ABORT_ANY_RE = _call_re("abortProgramNow")
_ABORT_HARD_RE = re.compile(r"\babortProgramNow\s*\(\s*1\s*\)\s*;")
# Require a standalone diagnostic in the same block. Some guards also
# stop at a Debug assertion before reaching their Release fallback.
_DIAGNOSTIC_RE = re.compile(
    r"(?<=[{};:])\s*(LOGF|printError)\s*\([^;{}]*\)\s*;\s*"
    r"(?:assert\s*\(\s*false\s*\)\s*;\s*)?"
)

# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------
#
# Each entry is:
#   (relative path,
#    exact function name,
#    number of abortProgramNow(1) calls expected in that function,
#    diagnostic operation,
#    short classification description)
#
# Candidates that share one function are aggregated into a single entry, so the
# expected count is the authority on how many aborts that function must keep.
# Low-level guards marked printError flush stderr directly. This list covers
# only sites where reporting is safe. Never require runtime logging from a
# signal handler, allocator failure, corrupt logger or abortProgramNow itself.

MANIFEST = [
    ("tunnels/Internals/WireGuardCommon/src/input.c", "wireguardCommonDecrypt", 1, "LOGF",
     "runtime decryption buffer geometry invariant"),
    ("tunnels/WireGuardClient/downstream/fin.c", "wireguardclientTunnelDownstreamFinish", 2, "LOGF",
     "persistent packet line and owned carrier inventory invariants"),
    ("tunnels/WireGuardClient/upstream/fin.c", "wireguardclientTunnelUpstreamFinish", 1, "LOGF",
     "persistent packet line invariant"),
    ("tunnels/WireGuardServer/common/bindings.c", "wireguardserverCreateBinding", 1, "LOGF",
     "non-reusable authorization epoch invariant"),
    ("tunnels/WireGuardServer/downstream/fin.c", "wireguardserverTunnelDownstreamFinish", 1, "LOGF",
     "persistent packet line invariant"),
    ("tunnels/AuthenticationClient/common/table.c", "nextUsersGeneration", 1, "LOGF",
     "installed authorization generation exhaustion"),
    ("tunnels/AuthenticationClient/common/table.c", "installStaging", 1, "LOGF",
     "installed authorization runtime migration invariant"),
    ("ww/objects/users_index.c", "usersPrepareSyncChange", 1, "LOGF",
     "a predecessor must have a valid active position"),
    ("ww/objects/users_index.c", "usersCommitSyncChange", 1, "LOGF",
     "a prepared replacement must still own its predecessor"),
    ("tunnels/AuthenticationClient/common/ledger.c", "authenticationclientLedgerSlot", 1, "LOGF",
     "reserved accounting slot insertion"),
    ("tunnels/AuthenticationClient/common/ledger.c", "ledgerReady", 1, "LOGF",
     "accounting queue ordinal exhaustion"),
    ("tunnels/AuthenticationClient/common/ledger.c", "authenticationclientLedgerRebaseLocked", 1, "LOGF",
     "published membership must have a reserved ledger slot"),
    ("tunnels/AuthenticationServer/common/policy.c", "appendRecord", 1, "LOGF",
     "policy revision exhaustion"),
    ("tunnels/AuthenticationServer/common/store.c", "storeAppend", 1, "LOGF",
     "uncertain authoritative journal commit precludes a shutdown save"),
    ("tunnels/AuthenticationServer/common/store.c", "authenticationserverStoreCommitEdit", 1, "LOGF",
     "failed restoration of a provisional account edit"),
    ("tunnels/AuthenticationServer/common/store.c", "authenticationserverStoreRetire", 1, "LOGF",
     "committed retirement lost its indexed membership"),
    ("ww/net/adapter.c", "disabledPayloadRoutine", 1, "LOGF",
     "shared adapter edge guard: impossible payload callback"),
    ("ww/net/adapter.c", "disabledRoutine", 1, "LOGF",
     "shared adapter edge guard: impossible non-payload callback"),
    ("ww/net/adapter.c", "adapterCreate", 1, "LOGF",
     "shared adapter edge guard: invalid edge classification"),
    ("tunnels/AuthenticationClient/upstream/init.c", "authenticationclientTunnelUpstreamInit", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationClient upstream/init.c"),
    ("tunnels/AuthenticationClient/upstream/payload.c", "authenticationclientTunnelUpstreamPayload", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationClient upstream/payload.c"),
    ("tunnels/AuthenticationClient/upstream/pause.c", "authenticationclientTunnelUpstreamPause", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationClient upstream/pause.c"),
    ("tunnels/AuthenticationClient/upstream/resume.c", "authenticationclientTunnelUpstreamResume", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationClient upstream/resume.c"),
    ("tunnels/AuthenticationClient/upstream/fin.c", "authenticationclientTunnelUpstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationClient upstream/fin.c"),
    ("tunnels/AuthenticationServer/downstream/est.c", "authenticationserverTunnelDownstreamEst", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationServer downstream/est.c"),
    ("tunnels/AuthenticationServer/downstream/payload.c", "authenticationserverTunnelDownstreamPayload", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationServer downstream/payload.c"),
    ("tunnels/AuthenticationServer/downstream/pause.c", "authenticationserverTunnelDownstreamPause", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationServer downstream/pause.c"),
    ("tunnels/AuthenticationServer/downstream/resume.c", "authenticationserverTunnelDownstreamResume", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationServer downstream/resume.c"),
    ("tunnels/AuthenticationServer/downstream/fin.c", "authenticationserverTunnelDownstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: AuthenticationServer downstream/fin.c"),
    ("tunnels/PacketSplitStream/upstream/fin.c", "packetsplitstreamTunnelUpstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: PacketSplitStream upstream/fin.c"),
    ("tunnels/PacketSplitStream/downstream/fin.c", "packetsplitstreamTunnelDownstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: PacketSplitStream downstream/fin.c"),
    ("tunnels/PacketsToConnection/downstream/fin.c", "ptcTunnelDownstreamFinish", 1, "LOGF",
     "a packet Finish must never detach a normal TCP or UDP service"),
    ("tunnels/StreamToPackets/upstream/fin.c", "streamtopacketsTunnelUpstreamFinish", 1, "LOGF",
     "a packet Finish must never retire a borrowed carrier"),
    ("tunnels/PacketsToConnection/upstream/fin.c", "ptcTunnelUpstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: PacketsToConnection upstream/fin.c"),
    ("tunnels/PacketsToConnection/upstream/pause.c", "ptcTunnelUpstreamPause", 1, "LOGF",
     "impossible flow-callback stub: PacketsToConnection upstream/pause.c"),
    ("tunnels/PacketsToConnection/upstream/resume.c", "ptcTunnelUpstreamResume", 1, "LOGF",
     "impossible flow-callback stub: PacketsToConnection upstream/resume.c"),
    ("tunnels/PacketsToStream/upstream/fin.c", "packetstostreamTunnelUpstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: PacketsToStream upstream/fin.c"),
    ("tunnels/ReverseClient/upstream/init.c", "reverseclientTunnelUpstreamInit", 1, "LOGF",
     "impossible flow-callback stub: ReverseClient upstream/init.c"),
    ("tunnels/ReverseServer/downstream/est.c", "reverseserverTunnelDownstreamEst", 1, "LOGF",
     "impossible flow-callback stub: ReverseServer downstream/est.c"),
    ("tunnels/Socks5Server/upstream/est.c", "socks5serverTunnelUpstreamEst", 1, "LOGF",
     "impossible flow-callback stub: Socks5Server upstream/est.c"),
    ("tunnels/SpeedTestClient/upstream/init.c", "speedtestclientTunnelUpstreamInit", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestClient upstream/init.c"),
    ("tunnels/SpeedTestClient/upstream/payload.c", "speedtestclientTunnelUpstreamPayload", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestClient upstream/payload.c"),
    ("tunnels/SpeedTestClient/upstream/pause.c", "speedtestclientTunnelUpstreamPause", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestClient upstream/pause.c"),
    ("tunnels/SpeedTestClient/upstream/resume.c", "speedtestclientTunnelUpstreamResume", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestClient upstream/resume.c"),
    ("tunnels/SpeedTestClient/upstream/fin.c", "speedtestclientTunnelUpstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestClient upstream/fin.c"),
    ("tunnels/SpeedTestServer/downstream/est.c", "speedtestserverTunnelDownstreamEst", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestServer downstream/est.c"),
    ("tunnels/SpeedTestServer/downstream/payload.c", "speedtestserverTunnelDownstreamPayload", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestServer downstream/payload.c"),
    ("tunnels/SpeedTestServer/downstream/pause.c", "speedtestserverTunnelDownstreamPause", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestServer downstream/pause.c"),
    ("tunnels/SpeedTestServer/downstream/resume.c", "speedtestserverTunnelDownstreamResume", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestServer downstream/resume.c"),
    ("tunnels/SpeedTestServer/downstream/fin.c", "speedtestserverTunnelDownstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: SpeedTestServer downstream/fin.c"),
    ("tunnels/StreamToPackets/downstream/fin.c", "streamtopacketsTunnelDownstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: StreamToPackets downstream/fin.c"),
    ("tunnels/TesterClient/downstream/init.c", "testerclientTunnelDownstreamInit", 1, "LOGF",
     "impossible flow-callback stub: TesterClient downstream/init.c"),
    ("tunnels/TesterClient/upstream/init.c", "testerclientTunnelUpstreamInit", 1, "LOGF",
     "impossible flow-callback stub: TesterClient upstream/init.c"),
    ("tunnels/TesterClient/upstream/payload.c", "testerclientTunnelUpstreamPayload", 1, "LOGF",
     "impossible flow-callback stub: TesterClient upstream/payload.c"),
    ("tunnels/TesterClient/upstream/pause.c", "testerclientTunnelUpstreamPause", 1, "LOGF",
     "impossible flow-callback stub: TesterClient upstream/pause.c"),
    ("tunnels/TesterClient/upstream/resume.c", "testerclientTunnelUpstreamResume", 1, "LOGF",
     "impossible flow-callback stub: TesterClient upstream/resume.c"),
    ("tunnels/TesterClient/upstream/fin.c", "testerclientTunnelUpstreamFinish", 1, "LOGF",
     "impossible flow-callback stub: TesterClient upstream/fin.c"),
    ("tunnels/UdpListener/downstream/init.c", "udplistenerTunnelDownstreamInit", 1, "LOGF",
     "impossible flow-callback stub: UdpListener downstream/init.c"),
    ("tunnels/IpManipulator/upstream/init.c", "ipmanipulatorUpstreamInit", 1, "LOGF",
     "runtime flow-callback invariant: IpManipulator Init must target its exact worker packet line"),
    ("ww/net/packet_tunnel.c", "packettunnelLifecycleAnchorUpstreamFinish", 1, "LOGF",
     "runtime flow-callback invariant: packet lifecycle anchor upstream fin worker packet line"),
    ("ww/net/packet_tunnel.c", "packettunnelLifecycleAnchorDownstreamFinish", 1, "LOGF",
     "runtime flow-callback invariant: packet lifecycle anchor downstream fin worker packet line"),
    ("tunnels/ReverseClient/common/pair.c", "reverseclientDetachDeadline", 1, "LOGF",
     "runtime flow-callback invariant: ReverseClient pair idle-table detachment"),
    ("tunnels/ReverseClient/common/pair.c", "reverseclientOpenPair", 1, "LOGF",
     "runtime flow-callback invariant: duplicate ReverseClient spare deadline"),
    ("tunnels/HalfDuplexServer/common/close.c", "waitingUpload", 1, "LOGF",
     "runtime flow-callback invariant: HalfDuplexServer upload map membership"),
    ("tunnels/HalfDuplexServer/upstream/fin.c", "halfduplexserverTunnelUpstreamFinish", 2, "LOGF",
     "runtime flow-callback invariant: HalfDuplexServer finish download map membership and state"),
    ("tunnels/TcpConnector/upstream/fin.c", "tcpconnectorTunnelUpstreamFinish", 1, "LOGF",
     "runtime flow-callback invariant: TcpConnector upstream fin idle-table removal"),
    ("tunnels/TcpConnector/upstream/init.c", "tcpconnectorTunnelUpstreamInit", 1, "LOGF",
     "runtime flow-callback invariant: TcpConnector upstream init missing prepared connection settings"),
    ("tunnels/TcpListener/downstream/fin.c", "tcplistenerTunnelDownstreamFinish", 1, "LOGF",
     "runtime flow-callback invariant: TcpListener downstream fin remove idle table"),
    ("tunnels/TlsClient/upstream/init.c", "tlsclientTunnelUpstreamInit", 1, "LOGF",
     "runtime flow-callback invariant: TlsClient upstream init unreachable branch"),
    ("tunnels/UdpConnector/upstream/init.c", "udpconnectorTunnelUpstreamInit", 2, "LOGF",
     "runtime flow-callback invariants: UdpConnector rejects worker packet lines and requires its domain resolver"),
    ("tunnels/UdpListener/downstream/fin.c", "udplistenerTunnelDownstreamFinish", 1, "LOGF",
     "runtime flow-callback invariant: UdpListener static Finish requires idle inventory membership"),
    ("tunnels/UdpListener/common/line_state.c", "udplistenerLinestateDestroy", 1, "LOGF",
     "runtime flow-callback invariant: UdpListener must remove an attached idle entry"),
    ("tunnels/UdpListener/common/dynamic_endpoint.c", "udplistenerDetachDynamicLine", 1, "LOGF",
     "runtime flow-callback invariant: UdpListener dynamic endpoint must own the exact departing line"),
    ("tunnels/UdpListener/common/dynamic_endpoint.c", "releaseDynamicEndpoint", 1, "LOGF",
     "dynamic endpoint must still belong to its worker during removal"),
    ("tunnels/template/instance/chain.c", "templateTunnelOnChain", 1, "LOGF",
     "disabled lifecycle callback stub: template onChain"),
    ("tunnels/AuthenticationClient/common/control_line.c", "authenticationclientOpenControlLine", 1, "LOGF",
     "helper/line-state invariant: AuthClient protocol worker not 0"),
    ("tunnels/AuthenticationClient/common/users_api.c", "authenticationclientAssertProfileEmpty", 1, "LOGF",
     "helper/line-state invariant: AuthClient users_api profile contract"),
    ("tunnels/IpManipulator/common/tricks/smugglefin/trick.c", "smugglefintrickFlushQueuedPackets", 1, "LOGF",
     "helper/line-state invariant: IpManipulator trick packet line died 1"),
    ("tunnels/IpManipulator/common/tricks/smugglefin/trick.c", "smugglefintrickUpstreamPayload", 1, "LOGF",
     "helper/line-state invariant: IpManipulator trick packet line died 2"),
    ("tunnels/Internals/MuxCommon/src/mux_child_flow.c", "muxHoldRemove", 1, "LOGF",
     "shared helper invariant: Mux local hold registry count integrity"),
    ("tunnels/Internals/MuxCommon/src/mux_wire.c", "muxRequirePadding", 1, "LOGF",
     "shared helper invariant: Mux header fits advertised padding"),
    ("tunnels/Internals/MuxCommon/src/mux_line.c", "muxDestroyLine", 5, "LOGF",
     "shared helper invariant: Mux links, ownership, CID map and retained queue accounting"),
    ("tunnels/MuxClient/common/line_state.c", "muxclientLinestateDestroy", 1, "LOGF",
     "helper/line-state invariant: MuxClient parent inventory"),
    ("tunnels/MuxServer/common/line_state.c", "muxserverLinestateDestroy", 2, "LOGF",
     "helper/line-state invariant: MuxServer detached registry and idle table"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorGetSingleProtocolNumber", 1, "LOGF",
     "helper/line-state invariant: PacketGenerator helpers default enum"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorResolveSourceAddress", 1, "LOGF",
     "helper/line-state invariant: PacketGenerator helpers computed index range"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorSendReadyPackets", 1, "LOGF",
     "helper/line-state invariant: PacketGenerator helpers packet line died 1"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorStartWorker", 1, "LOGF",
     "helper/line-state invariant: PacketGenerator helpers packet line died 2"),
    ("tunnels/PacketsToConnection/common/netif.c", "ptcEmitPacketBufferAdmitted", 1, "LOGF",
     "helper/line-state invariant: PacketsToConn admitted packet publication line died"),
    ("tunnels/SoftIpLimiter/common/helpers.c", "softiplimiterTableAdmit", 1, "LOGF",
     "runtime identity invariant: expired admission generations must never be reused"),
    ("tunnels/TcpConnector/common/helpers.c", "tcpconnectorInitiateClose", 1, "LOGF",
     "helper/line-state invariant: TcpConnector idle removal on socket loss or overflow"),
    ("tunnels/TcpConnector/common/line_state.c", "tcpconnectorLinestateDestroy", 1, "LOGF",
     "helper/line-state invariant: TcpConnector line_state live idle entry"),
    ("tunnels/TcpListener/common/helpers.c", "tcplistenerInitiateClose", 1, "LOGF",
     "helper/line-state invariant: TcpListener idle removal on socket loss or overflow"),
    ("tunnels/TcpListener/common/line_state.c", "tcplistenerLinestateDestroy", 1, "LOGF",
     "helper/line-state invariant: TcpListener line_state live idle entry"),
    ("tunnels/TcpUdpConnector/common/helpers.c", "tcpudpconnectorGetSelectedUpstreamTunnel", 1, "LOGF",
     "helper/line-state invariant: TcpUdpConnector helpers internal connector"),
    ("tunnels/TcpUdpListener/common/helpers.c", "tcpudplistenerValidateSource", 1, "LOGF",
     "helper/line-state invariant: TcpUdpListener helpers protocol flags"),
    ("tunnels/TesterServer/common/helpers.c", "testerserverResponseSendTask", 2, "LOGF",
     "helper/line-state invariant: TesterServer helpers packet line died and zero writable capacity"),
    ("tunnels/UdpConnector/common/socket_pool.c", "udpconnectorRemoveLineIdle", 1, "LOGF",
     "helper/line-state invariant: UdpConnector socket pool remove idle table"),
    ("tunnels/UdpConnector/common/socket_pool.c", "udpconnectorBindingMapErase", 1, "LOGF",
     "helper/line-state invariant: UdpConnector binding map publication agreement"),
    ("tunnels/UdpConnector/common/socket_pool.c", "udpconnectorOnSocketClose", 2, "LOGF",
     "helper/line-state invariant: UdpConnector closing socket binding ownership"),
    ("tunnels/UdpConnector/common/line_state.c", "udpconnectorReleasePacketState", 1, "LOGF",
     "helper/line-state invariant: UdpConnector line_state retained published ownership"),
    ("tunnels/UdpConnector/instance/stop.c", "udpconnectorTunnelOnWorkerStop", 1, "LOGF",
     "shutdown invariant: UdpConnector worker drain must settle every socket binding"),
    ("tunnels/UdpConnector/instance/destroy.c", "udpconnectorTunnelDestroy", 1, "LOGF",
     "shutdown invariant: UdpConnector destroy requires empty worker-local pools"),
    ("tunnels/AuthenticationClient/instance/start.c", "authenticationclientStartOnWorker0", 1, "LOGF",
     "worker-task invariant: AuthClient start worker 0"),
    ("tunnels/TesterClient/instance/start.c", "testerclientStartLine", 1, "LOGF",
     "worker-task invariant: TesterClient start packet line died"),
    ("tunnels/Internals/KcpCommon/src/session.c", "sendRecord", 1, "LOGF",
     "session output invariant: KCP refused a validated record"),
    ("tunnels/Internals/KcpCommon/src/session.c", "kcpSessionCreate", 1, "LOGF",
     "session initialization invariant: Kcp impossible KCP geometry rejection"),
    ("tunnels/Router/common/geoip.c", "routerGeoipLookupCountry", 1, "LOGF",
     "per-request evaluation invariant: Router GeoIP database was never opened"),
    ("tunnels/Internals/DomainResolver/instance/api.c", "domainresolverTunnelSetPrepareHook", 3, "LOGF",
     "internal API / unsafe destruction: DomainResolver prepare-hook order and line-state arithmetic"),
    # ------------------------------------------------------------------
    # Tester internal invariants. A failed integrity test is a runtime verdict
    # that requests an orderly shutdown (see EXCLUSIONS), but a payload
    # generator asked for an impossible payload, a pool with no writable
    # capacity, a close scheduled before verification and a Finish on a
    # persistent worker packet line are all broken internal state. They must
    # hard-abort and must never reach the orderly verdict helper.
    # ------------------------------------------------------------------
    ("tunnels/TesterClient/common/helpers.c", "testerclientCreatePayload", 4, "LOGF",
     "tester invariant: TesterClient impossible payload-generator states"),
    ("tunnels/TesterClient/common/helpers.c", "testerclientRequestSendTask", 1, "LOGF",
     "tester invariant: TesterClient zero writable large-buffer capacity"),
    ("tunnels/TesterClient/common/helpers.c", "testerclientCloseCompletedStreamTask", 1, "LOGF",
     "tester invariant: TesterClient close scheduled before verification"),
    ("tunnels/TesterClient/downstream/payload.c", "testerclientTunnelDownstreamPayloadStateless", 1, "LOGF",
     "tester invariant: TesterClient stateless response count/mask disagreement"),
    ("tunnels/TesterClient/downstream/fin.c", "testerclientTunnelDownstreamFinish", 1, "LOGF",
     "tester invariant: TesterClient Finish on a persistent packet line"),
    ("tunnels/TesterServer/common/helpers.c", "testerserverCreatePayload", 4, "LOGF",
     "tester invariant: TesterServer impossible payload-generator states"),
    ("tunnels/TesterServer/upstream/fin.c", "testerserverTunnelUpstreamFinish", 1, "LOGF",
     "tester invariant: TesterServer Finish on a persistent packet line"),
    ("tunnels/TesterServer/downstream/fin.c", "testerserverTunnelDownstreamFinish", 2, "LOGF",
     "tester invariant: TesterServer packet-line Finish and disabled stream-mode callback"),
    # ------------------------------------------------------------------
    # Worker-dispatch packet-line invariant outside tunnels/. A persistent
    # worker packet line is process-lifetime state, so its death during chain
    # initialization invalidates the assumptions orderly teardown relies on.
    # ------------------------------------------------------------------
    ("ww/managers/node_manager.c", "nodemanagerInitializeLineOnTargetWorker", 1, "LOGF",
     "worker-task invariant: NodeManager persistent packet line died during chain init"),
    # ------------------------------------------------------------------
    # Cleanup-run Category-D classifications. These branches either prevent
    # an immediate invalid dereference/rewire or reject a lifetime violation
    # that would leave shared runtime state unsafe to continue using.
    # ------------------------------------------------------------------
    ("tunnels/Internals/FecCommon/src/tunnel.c", "fecDestroyTunnel", 1, "LOGF",
     "FEC codecs must outlive all borrowed line callbacks"),
    ("tunnels/RealityServer/instance/destroy.c", "realityserverTunnelstateDestroy", 1, "LOGF",
     "RealityServer cannot destroy its worker table with live visitors"),
    ("tunnels/VmessServer/common/flow.c", "vmessserverDrainResponse", 1, "LOGF",
     "a reserved response suffix must fit back in its FIFO"),
    ("tunnels/IpManipulator/common/flow_table.c", "flowtableAbortStructuralCorruption", 1, "LOGF",
     "runtime table invariant: IpManipulator heap or bucket corruption before unsafe mutation"),
    ("tunnels/Internals/MuxCommon/src/mux_line.c", "muxLeaveConnection", 3, "LOGF",
     "runtime link invariant: Mux child unlink would rewire invalid state"),
    ("tunnels/ConnectionToPackets/downstream/payload.c", "ctpTunnelDownstreamPayload", 1, "LOGF",
     "runtime packet-line invariant: packet input must use the chain-owned packet line"),
    ("tunnels/PacketsToConnection/common/line_lifecycle.c", "ptcOwnedLineRegister", 1, "LOGF",
     "runtime ownership invariant: PacketsToConnection registration would index or relink invalid storage"),
    ("tunnels/PacketsToConnection/common/line_lifecycle.c", "ptcOwnedLineUnregister", 2, "LOGF",
     "runtime ownership invariant: PacketsToConnection unregister would corrupt the owned-line registry"),
    ("tunnels/TesterServer/downstream/est.c", "testerserverTunnelDownstreamEst", 1, "LOGF",
     "impossible flow-callback stub: TesterServer downstream est in stream mode"),
    ("tunnels/TesterServer/downstream/init.c", "testerserverTunnelDownstreamInit", 1, "LOGF",
     "impossible flow-callback stub: TesterServer downstream init in stream mode"),
    ("tunnels/TesterServer/downstream/pause.c", "testerserverTunnelDownstreamPause", 1, "LOGF",
     "impossible flow-callback stub: TesterServer downstream pause in stream mode"),
    ("tunnels/TesterServer/downstream/payload.c", "testerserverTunnelDownstreamPayloadAfterAffinity", 1, "LOGF",
     "impossible flow-callback stub: TesterServer downstream payload in stream mode"),
    ("tunnels/TesterServer/downstream/resume.c", "testerserverTunnelDownstreamResume", 1, "LOGF",
     "impossible flow-callback stub: TesterServer downstream resume in stream mode"),
    ("ww/base/quiescence_gate.c", "quiescenceGateAbortUnderflow", 1, "LOGF",
     "runtime reference invariant: quiescence-gate leave underflow"),
    ("ww/base/widle_table.c", "idletableReleaseMessageRef", 1, "LOGF",
     "runtime reference invariant: idle-table posted-message underflow"),
    ("ww/bufio/buffer_stream.c", "bufferstreamCopyBytesAt", 2, "printError",
     "runtime buffer invariant: BufferStream invalid copy range or inconsistent segment accounting"),
    ("ww/bufio/master_pool.h", "masterpoolRecordCheckout", 1, "printError",
     "runtime allocator invariant: master-pool checkout counter overflow"),
    ("ww/bufio/master_pool.h", "masterpoolRecordReturn", 1, "printError",
     "runtime allocator invariant: master-pool return counter underflow"),
    ("ww/devices/device_frag_affinity.c", "deviceFragOfferLocked", 1, "LOGF",
     "runtime allocator invariant: queried and acquired fragment storage geometry differ"),
    ("ww/devices/device_reader_session.c", "deviceReaderSessionUnref", 1, "LOGF",
     "runtime reference invariant: device reader session underflow"),
    ("ww/devices/device_writer_channel.c", "deviceWriterChannelClose", 1, "LOGF",
     "runtime ownership invariant: device writer channel generation close"),
    ("ww/instance/worker_messages.c", "sendWorkerMessageForceQueueTransactional", 1, "LOGF",
     "runtime queue invariant: transactional worker-message rollback identity"),
    ("ww/instance/worker_messages.c", "runTimedTask", 1, "LOGF",
     "runtime queue invariant: timed worker-message owner detachment"),
    ("ww/managers/signal_manager.c", "windowsHandlerGateLeave", 1, "printError",
     "runtime reference invariant: Windows control-handler gate underflow"),
    ("ww/managers/socket_manager.c", "socketManagerBuildOwnedChainCommand", 1, "LOGF",
     "internal command invariant: socket-manager owned-chain action enum"),
    ("ww/managers/socket_manager.c", "publishEndpoint", 1, "LOGF",
     "runtime ownership invariant: pre-reserved endpoint publication cannot fail"),
    ("ww/lwip/engine_runtime.c", "wwLwipRuntimeDestroyWorker", 1, "LOGF",
     "shutdown teardown invariant: engine release requires detached owner timer roots"),
    ("ww/lwip/engine_runtime.c", "wwLwipRuntimeFinalize", 1, "LOGF",
     "shutdown teardown invariant: shared storage must outlive every worker engine"),
    ("ww/net/address_context.h", "addresscontextToSockAddr", 2, "printError",
     "runtime address invariant: sockaddr conversion would otherwise use invalid address state"),
    ("ww/net/line.c", "lineUnref", 2, "LOGF",
     "runtime line-lifetime invariant: reference underflow or live final release"),
    ("ww/net/line.c", "lineCapturePayloadRoute", 1, "LOGF",
     "a route snapshot must be taken on the owning worker"),
    ("ww/net/line.h", "lineRetainAllocation", 1, "printError",
     "runtime line-lifetime invariant: zero references or reference overflow"),
    ("ww/net/line.h", "lineRef", 1, "printError",
     "runtime line-lifetime invariant: checked reference after logical death"),
    ("ww/net/line.c", "lineReleaseUnregistered", 1, "LOGF",
     "only an unregistered, unattached line with its sole initial hold permits raw release"),
    ("ww/net/packet_tunnel.c", "packettunnelLifecycleAnchorPublish", 3, "LOGF",
     "runtime packet-line invariant: lifecycle-anchor publication must keep the worker packet line alive"),
    ("ww/net/pipe_tunnel.c", "pipePairRef", 1, "LOGF",
     "runtime reference invariant: PipeTunnel pair reference is dead or overflowed"),
    ("ww/net/pipe_tunnel.c", "pipePairUnref", 2, "LOGF",
     "runtime ownership invariant: PipeTunnel pair underflow or final release while attached"),
    ("ww/net/pipe_tunnel.c", "pipePairMaybeUnregister", 1, "LOGF",
     "runtime list invariant: PipeTunnel pair registry head mismatch"),
    ("ww/net/pipe_tunnel.c", "pipePairDetach", 1, "LOGF",
     "runtime ownership invariant: PipeTunnel detach received an unrelated line"),
    ("ww/net/pipe_tunnel.c", "pipeSend", 1, "LOGF",
     "runtime dispatch invariant: PipeTunnel message kind has no callback"),
    ("ww/net/pipe_tunnel.c", "pipetunnelDefaultOnStop", 1, "LOGF",
     "all workers must settle their PipeTunnel pairs before final Stop"),
    ("ww/net/pipe_tunnel.c", "pipetunnelDestroy", 1, "LOGF",
     "runtime ownership invariant: PipeTunnel destroy with live pairs"),
    # Managed relays, including Encryption and PipeTunnel, share these
    # direction and lifetime checks at the dispatch boundary.
    ("ww/net/tunnel_dispatch.c", "dispatchWorker", 1, "LOGF",
     "only the owning worker may dispatch a line"),
    ("ww/net/tunnel_dispatch.c", "dispatchBoundary", 1, "LOGF",
     "only the worker bound to the callback loop may service its queued deliveries"),
    ("ww/net/tunnel_route_internal.h", "selectEdge", 1, "LOGF",
     "normal Init requires membership in the same finalized chain"),
    ("ww/net/tunnel_dispatch.c", "lineRegisterCreator", 3, "LOGF",
     "registration requires a fresh normal allocation, an owner in the line's finalized chain and a fresh creator slot"),
    ("ww/net/tunnel_dispatch.c", "enterLine", 1, "LOGF",
     "a temporary lifetime hold must never wrap the counter"),
    ("ww/net/tunnel_dispatch.c", "leaveLine", 1, "LOGF",
     "dispatch must release a temporary hold and preserve the worker packet line's chain hold"),
    ("ww/net/tunnel_dispatch.c", "bypassPacket", 1, "LOGF",
     "physical bypass is restricted to worker packet lines"),
    ("ww/net/tunnel_dispatch.c", "setPayloadGate", 1, "LOGF",
     "a shared packet line cannot park a peer's payload or enter normal overflow cleanup"),
    ("ww/net/tunnel_dispatch.c", "invokeFlow", 1, "LOGF",
     "a dispatch entry must name a valid flow event"),
    ("ww/net/tunnel_dispatch.c", "requestTransition", 3, "LOGF",
     "only local slots retire, only middle relays forward transparently, Finish owns its cleanup"),
    ("ww/net/tunnel_dispatch.c", "dispatchDirectional", 2, "LOGF",
     "normal flow requires a creator, upstream Init and downstream Est"),
    ("ww/net/tunnel.h", "tunnelGetCorrectAlignedStateSize", 1, "printError",
     "runtime geometry invariant: tunnel-state alignment overflow"),
    ("ww/net/tunnel.h", "tunnelGetCorrectAlignedLineStateSize", 1, "printError",
     "runtime geometry invariant: line-state alignment overflow"),
]


# Function-level exclusions. These are call sites that must NOT become
# Category-D hard aborts. Each entry pins the intended termination policy in one
# exact function, so an unrelated process-control call elsewhere in the same
# file can no longer satisfy the check.
#
#   (relative path, function name, {call name: expected count}, anchors, why)
#
# The legacy terminateProgram() spelling remains a zero-call check for audited
# Category-C functions so it cannot be reintroduced unnoticed.

EXCLUSIONS = [
    ("tunnels/PacketsToConnection/upstream/payload.c", "ptcTunnelUpstreamPayload",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "unsupported external fragments are bounded input drops"),
    # Leave delegates its fatal branch to a cold helper, keeping logger selection
    # out of the public header. Pin both the helper's abort above and this call.
    ("ww/base/quiescence_gate.h", "quiescenceGateLeave",
     {"quiescenceGateAbortUnderflow": 1, "terminateProgram": 0,
      "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "runtime reference invariant: quiescence-gate leave delegates fatal underflow"),
    ("tunnels/TesterClient/common/helpers.c", "testerclientFail",
     {"terminateProgram": 0, "abortProgramNow": 1, "requestProgramShutdown": 1},
     (),
     "orderly runtime shutdown request from an arbitrary worker"),
    ("tunnels/TesterServer/common/helpers.c", "testerserverReportFailure",
     {"terminateProgram": 0, "abortProgramNow": 1, "requestProgramShutdown": 1},
     (),
     "orderly runtime shutdown request from an arbitrary worker"),
    ("tunnels/TesterServer/common/helpers.c", "testerserverFail",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     ("testerserverReportFailure(",),
     "local failures use the same orderly shutdown request as an incomplete Finish"),
    ("tunnels/TesterClient/common/helpers.c", "testerclientRequestSuccessfulShutdown",
     {"terminateProgram": 0, "abortProgramNow": 1, "requestProgramShutdown": 1},
     (),
     "Category-A successful completion, isolated from every invariant abort"),
    # ------------------------------------------------------------------
    # Category-C: one line or one request failed. These functions must not
    # terminate, abort, or request a shutdown of the process; they clean up and
    # close only the affected line. Every one of them is pinned at zero calls to
    # all three process APIs.
    # ------------------------------------------------------------------
    # Pin the shared frame writer, Reactive Mux batch encoder, and each
    # endpoint's dispatch and encoding failure paths.
    ("tunnels/Internals/MuxCommon/src/reactive/encode.c", "muxEncodeBatch",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: oversized valid Mux payload is fragmented, never fatal"),
    ("tunnels/Internals/MuxCommon/src/mux_wire.c", "muxMakeMuxFrame",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: Mux frame encoder must not police payload size fatally"),
    ("tunnels/MuxClient/upstream/payload.c", "muxclientTunnelUpstreamPayload",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: MuxClient payload entry delegates local child closure"),
    ("tunnels/Internals/MuxCommon/src/mux_wire.c", "muxEncodeDataFrame",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: a fitting Mux frame has no process-level failure path"),
    ("tunnels/MuxServer/downstream/payload.c", "muxserverTunnelDownstreamPayload",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: MuxServer payload entry delegates local child closure"),
    ("tunnels/Internals/MuxCommon/src/reactive/output.c", "muxReactiveSend",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: Mux encoding and queue refusals stay local to the child or carrier"),
    ("tunnels/TlsClient/common/line_state.c", "tlsclientLinestateInitializeWithShaping",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: TlsClient per-line BoringSSL allocation failure closes one line"),
    ("tunnels/TlsServer/common/helpers.c", "tlsserverArmHandshakeDeadline",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: TlsServer per-line timer allocation failure closes one line"),
    ("ww/net/traffic_shaper.c", "trafficshaperSchedule",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     ("return false;",),
     "Category-C: shared shaping timer/continuation refusal returns to the line adapter"),
    ("tunnels/SpeedLimit/common/helpers.c", "speedlimitCloseLineOnDrainFailure",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     ("tunnelCloseFrom(tunnel, line, speedlimitLinestateDestroy);",),
     "Category-C: SpeedLimit shaping failure closes and settles only the affected line"),
    ("tunnels/HalfDuplexServer/upstream/payload.c", "checkWaitingLimit",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     ("tunnelCloseFrom(t, l, halfduplexserverCleanup);",),
     "Category-C: a full waiting buffer closes one upload through its checked map cleanup"),
    ("tunnels/TcpUdpConnector/common/helpers.c", "tcpudpconnectorSelectUpstreamTunnel",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     ("return NULL;",),
     "Category-C: TcpUdpConnector returns an unsupported destination offer to Init"),
    ("tunnels/TcpUdpConnector/upstream/init.c", "tcpudpconnectorTunnelUpstreamInit",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     ("tunnelLogTransportRefusal(t, lineGetDestinationAddressContext(l), kAddressContextTransportBoth);",
      "tunnelCloseFrom(t, l, NULL);"),
     "Category-C: TcpUdpConnector rejects one line instead of terminating"),
    ("tunnels/Router/common/geoip.c", "routerGeoipReadIsoCode",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: Router MaxMind read errors propagate as evaluation failures"),
    ("tunnels/Router/common/geosite_db.c", "geositeRegexPatternsMatch",
     {"terminateProgram": 0, "abortProgramNow": 0, "requestProgramShutdown": 0},
     (),
     "Category-C: peer-reachable regex failure must never be a process-kill primitive"),
]


# A candidate function may only keep a non-Category-D termination call when the
# audit deliberately left it there. Every such call is listed here with its
# exact expected count; every other candidate function must have none.
#
# This is currently empty: authenticationclientStartOnWorker0() used to retain a
# ping-timer terminateProgram(), but that timer failure is a Category-B runtime
# failure and now lives in authenticationclientStartPingTimer(), which
# tests/tunnels_orderly_shutdown_policy_test.py pins.
RETAINED_NON_ABORT_CALLS = {}


# Removals the previous line-proximity checker silently accepted. They are
# re-exercised by name so the regression cannot come back unnoticed.
MANDATORY_REGRESSION_MUTATIONS = [
    ("tunnels/ReverseClient/common/pair.c", "reverseclientDetachDeadline"),
    ("tunnels/Internals/MuxCommon/src/mux_line.c", "muxDestroyLine"),
    ("tunnels/MuxClient/common/line_state.c", "muxclientLinestateDestroy"),
    ("tunnels/MuxServer/common/line_state.c", "muxserverLinestateDestroy"),
    ("tunnels/Internals/DomainResolver/instance/api.c", "domainresolverTunnelSetPrepareHook"),
]


# ---------------------------------------------------------------------------
# Source access and analysis caches
# ---------------------------------------------------------------------------

_FILE_CACHE = {}


def read_source(rel_path, source_overrides):
    if source_overrides and rel_path in source_overrides:
        return source_overrides[rel_path]
    if rel_path not in _FILE_CACHE:
        full_path = os.path.join(ROOT, rel_path)
        if not os.path.exists(full_path):
            return None
        with open(full_path, "r", encoding="utf-8") as handle:
            _FILE_CACHE[rel_path] = handle.read()
    return _FILE_CACHE[rel_path]








# ---------------------------------------------------------------------------
# Policy verification
# ---------------------------------------------------------------------------

def verify_policy(source_overrides=None):
    errors = []
    checked_functions = 0
    checked_aborts = 0

    expected_total = sum(entry[2] for entry in MANIFEST)
    if expected_total != EXPECTED_TOTAL_ABORTS:
        errors.append(
            "Manifest accounts for %d aborts, expected exactly %d"
            % (expected_total, EXPECTED_TOTAL_ABORTS)
        )

    seen_keys = set()
    for rel_path, function, expected, diagnostic, description in MANIFEST:
        key = (rel_path, function)
        if key in seen_keys:
            errors.append("Duplicate manifest entry for %s::%s" % (rel_path, function))
            continue
        seen_keys.add(key)

        content = read_source(rel_path, source_overrides)
        if content is None:
            errors.append("[%s] Candidate file missing: %s" % (description, rel_path))
            continue

        span = resolve_function(content, rel_path, function, description, errors)
        if span is None:
            continue

        checked_functions += 1
        checked_aborts += expected

        masked, _ = analyze(content)
        body_masked = masked[span[0]:span[1]]
        body_line = line_of(content, span[0])

        total_aborts = len(_ABORT_ANY_RE.findall(body_masked))
        aborts = list(_ABORT_HARD_RE.finditer(body_masked))
        hard_aborts = len(aborts)

        if hard_aborts != expected:
            errors.append(
                "[%s] %s::%s (line %d) has %d abortProgramNow(1); call(s), expected %d"
                % (description, rel_path, function, body_line, hard_aborts, expected)
            )
        if total_aborts != hard_aborts:
            errors.append(
                "[%s] %s::%s (line %d) has %d abortProgramNow() call(s) but only %d use exit code 1"
                % (description, rel_path, function, body_line, total_aborts, hard_aborts)
            )

        retained = RETAINED_NON_ABORT_CALLS.get(key, {})

        expected_terminate = retained.get("terminateProgram", 0)
        reintroduced = count_calls(masked, span, "terminateProgram")
        if reintroduced != expected_terminate:
            errors.append(
                "[%s] %s::%s (line %d) has %d terminateProgram() call(s), expected %d"
                % (description, rel_path, function, body_line, reintroduced, expected_terminate)
            )

        expected_request = retained.get("requestProgramShutdown", 0)
        requested = count_calls(masked, span, "requestProgramShutdown")
        if requested != expected_request:
            errors.append(
                "[%s] %s::%s (line %d) has %d requestProgramShutdown() call(s), expected %d; "
                "this site must abort immediately"
                % (description, rel_path, function, body_line, requested, expected_request)
            )

        reported = {match.end() for match in _DIAGNOSTIC_RE.finditer(body_masked)
                    if match.group(1) == diagnostic}
        for abort in aborts:
            if abort.start() not in reported:
                errors.append(
                    "[%s] %s::%s (line %d) needs %s() before abortProgramNow(1)"
                    % (description, rel_path, function, line_of(content, span[0] + abort.start()), diagnostic)
                )

    for rel_path, function, expected_calls, anchors, reason in EXCLUSIONS:
        content = read_source(rel_path, source_overrides)
        if content is None:
            errors.append("[exclusion: %s] Excluded file missing: %s" % (reason, rel_path))
            continue

        label = "exclusion: %s" % reason
        span = resolve_function(content, rel_path, function, label, errors)
        if span is None:
            continue

        masked, _ = analyze(content)
        body_masked = masked[span[0]:span[1]]
        body_line = line_of(content, span[0])

        for call_name, expected_count in sorted(expected_calls.items()):
            actual = count_calls(masked, span, call_name)
            if actual != expected_count:
                errors.append(
                    "[%s] %s::%s (line %d) has %d %s() call(s), expected %d"
                    % (label, rel_path, function, body_line, actual, call_name, expected_count)
                )

        for anchor in anchors:
            if anchor not in body_masked:
                errors.append(
                    "[%s] %s::%s (line %d) lost the local failure step %r"
                    % (label, rel_path, function, body_line, anchor)
                )

    return errors, checked_functions, checked_aborts


# ---------------------------------------------------------------------------
# Mutation testing
# ---------------------------------------------------------------------------

def abort_call_spans(content, function):
    masked, definitions = analyze(content)
    span = definitions[function][0]
    return [match.span() for match in _ABORT_HARD_RE.finditer(masked, span[0], span[1])]


def mutate_abort(content, function, index, replacement):
    start, end = abort_call_spans(content, function)[index]
    return content[:start] + replacement + content[end:]


def mutate_exclusion_to_hard_abort(content, function, call_name):
    masked, definitions = analyze(content)
    span = definitions[function][0]
    match = _CALL_PATTERNS[call_name].search(masked, span[0], span[1])
    start = match.start()
    return content[:start] + "abortProgramNow" + content[start + len(call_name):]


def mutate_insert_call(content, function, snippet):
    """Insert ``snippet`` right after the opening brace of ``function``'s body."""
    _masked, definitions = analyze(content)
    body_start = definitions[function][0][0]
    insert_at = body_start + 1
    return content[:insert_at] + "\n    " + snippet + content[insert_at:]


class MutationRunner:
    def __init__(self):
        self.applied = 0
        self.escaped = []

    def expect_failure(self, label, rel_path, mutated):
        self.applied += 1
        errors, _, _ = verify_policy({rel_path: mutated})
        if not errors:
            self.escaped.append(label)
            return False
        return True


def run_mutation_tests():
    print("Running mutation tests on the policy checker...")
    runner = MutationRunner()

    # A wording-only edit must survive. Losing write-through before an
    # immediate exit must fail even when the old text remains in the source.
    path = "ww/net/adapter.c"
    content = read_source(path, None)
    masked, definitions = analyze(content)
    span = definitions["disabledPayloadRoutine"][0]
    start = _DIAGNOSTIC_RE.search(masked, *span).start(1)
    end = masked.index(";", start) + 1
    prefix, call, suffix = content[:start], content[start:end], content[end:]
    errors, _, _ = verify_policy({path: prefix + 'LOGF("different wording");' + suffix})
    if errors:
        raise AssertionError("diagnostic wording changed the verdict: %s" % errors)
    runner.expect_failure("commented diagnostic", path, prefix + "/*" + call + "*/" + suffix)
    runner.expect_failure("downgraded diagnostic", path, prefix + call.replace("LOGF", "LOGE", 1) + suffix)

    replacements = [
        ("terminateProgram", "terminateProgram(1);"),
        ("requestProgramShutdown", "requestProgramShutdown(1);"),
        ("exit code 0", "abortProgramNow(0);"),
        ("commented out", "// abortProgramNow(1);"),
        ("string literal", '(void) "abortProgramNow(1);";'),
        ("declaration only", "void abortProgramNow(int);"),
    ]

    covered_regressions = set()

    for rel_path, function, expected, _diagnostic, _description in MANIFEST:
        content = read_source(rel_path, None)
        spans = abort_call_spans(content, function)
        if len(spans) != expected:
            runner.escaped.append(
                "%s::%s: found %d mutable abort call(s), manifest expects %d"
                % (rel_path, function, len(spans), expected)
            )
            continue

        # 1 & 2: every required abort must be individually load-bearing.
        for index in range(expected):
            label = "%s::%s remove abort #%d" % (rel_path, function, index + 1)
            runner.expect_failure(label, rel_path, mutate_abort(content, function, index, ""))
            if rel_path.startswith("tunnels/Tester"):
                verdict = "testerserverFail" if "TesterServer" in rel_path else "testerclientFail"
                runner.expect_failure(
                    "%s::%s reached the orderly verdict before abort #%d" % (rel_path, function, index + 1),
                    rel_path, mutate_abort(content, function, index, verdict + '(t, l, "x"); abortProgramNow(1);')
                )

        # 3 - 6: lookalikes must never satisfy a candidate.
        for name, replacement in replacements:
            label = "%s::%s abort #1 -> %s" % (rel_path, function, name)
            runner.expect_failure(
                label, rel_path, mutate_abort(content, function, 0, replacement)
            )

        if (rel_path, function) in MANDATORY_REGRESSION_MUTATIONS:
            covered_regressions.add((rel_path, function))

    # Deliberately retained non-Category-D calls must not drift either.
    for (rel_path, function), retained in sorted(RETAINED_NON_ABORT_CALLS.items()):
        content = read_source(rel_path, None)
        for call_name in sorted(retained):
            label = "retained %s::%s %s() -> abortProgramNow()" % (rel_path, function, call_name)
            runner.expect_failure(
                label, rel_path, mutate_exclusion_to_hard_abort(content, function, call_name)
            )

    # 7: exclusions must not drift toward a Category-D hard abort.
    for rel_path, function, expected_calls, _anchors, reason in EXCLUSIONS:
        content = read_source(rel_path, None)
        for call_name, expected_count in sorted(expected_calls.items()):
            if call_name == "abortProgramNow" or expected_count == 0:
                continue
            label = "exclusion %s::%s %s() -> abortProgramNow()" % (rel_path, function, call_name)
            runner.expect_failure(
                label, rel_path, mutate_exclusion_to_hard_abort(content, function, call_name)
            )

    # 8: a Category-C function pinned at zero calls must reject every process API that is
    #    smuggled back into it. Removing a call cannot be mutated there, so the inverse is
    #    exercised instead: inject one and require the checker to catch it.
    for rel_path, function, expected_calls, _anchors, reason in EXCLUSIONS:
        content = read_source(rel_path, None)
        for call_name, expected_count in sorted(expected_calls.items()):
            if expected_count != 0:
                continue
            snippet = "%s(1);" % call_name
            label = "exclusion %s::%s gained %s" % (rel_path, function, snippet)
            runner.expect_failure(
                label, rel_path, mutate_insert_call(content, function, snippet)
            )

    missing_regressions = [
        entry for entry in MANDATORY_REGRESSION_MUTATIONS if entry not in covered_regressions
    ]
    for rel_path, function in missing_regressions:
        runner.escaped.append(
            "mandatory regression mutation never ran for %s::%s" % (rel_path, function)
        )

    if runner.escaped:
        print("Mutation testing FAILED: %d mutation(s) were not detected:" % len(runner.escaped))
        for label in runner.escaped:
            print("  - %s" % label)
        return False

    print(
        "  %d mutations applied, all detected (including the %d previously missed removals)."
        % (runner.applied, sum(entry[2] for entry in MANIFEST if (entry[0], entry[1]) in MANDATORY_REGRESSION_MUTATIONS))
    )
    return True


def main():
    errors, checked_functions, checked_aborts = verify_policy()

    if errors:
        print("Policy Check FAILED with %d error(s):" % len(errors))
        for error in errors:
            print("  - %s" % error)
        sys.exit(1)

    print(
        "Policy Check PASSED: %d Category-D abortProgramNow(1) call(s) across %d function(s), "
        "%d function-level exclusion(s) intact."
        % (checked_aborts, checked_functions, len(EXCLUSIONS))
    )

    if "--mutation-test" in sys.argv or "-m" in sys.argv:
        if not run_mutation_tests():
            sys.exit(1)


if __name__ == "__main__":
    main()
