#!/usr/bin/env python3
"""Keep tunnel flow and retirement on the public dispatch helpers.

Scan tunnel C and C++ sources and headers for callback reads, direct
dispatch, neighbor pointers used as owners, chain destruction and access
to private dispatch slots or line lifetime counters.
Track raw callback registrations in tunnels, the network core and the socket manager.
Also check runtime and fixture sources for obsolete hook fields and flow APIs.
The lexical scanner ignores comments and literals. CTest runs this check
as waterwall.tunnel_callback_dispatch_policy.
"""

import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "support" / "python"))
from wwtest.source_policy import find_function_definitions, line_of, mask_source


PROGRESS_HOOK = r"onRetry(?:Upstream|Downstream)|onProtocolProgress"
OBSOLETE_HOOK = r"on(?:Produce|Writable|Resume|Pressure)"
OBSOLETE_API = (
    r"payloadAdmission[UD]|tunnelWakePayload|tunnel_(?:payload_(?:plan|admission)|readiness)_t|"
    r"kPayload(?:Ready|Blocked|Impossible)|"
    r"tunnelCancel(?:Upstream|Downstream)?(?:Producer|Writer|Resume)|tunnel(?:Writer|Resume)Pending|"
    r"tunnelResumeOperation|tunnel_resume_operation_t|kTunnelResume(?:None|Producer|Writer)|"
    r"tunnel(?:Manage(?:Relay)?Input|RelayInput|PressurePending)|kTunnelDecision\w+|"
    r"tunnel_(?:feedback_wait_[st]|decision_kind_t)|TunnelFeedbackFn|"
    r"tunnel(?:Decide|Continue(?:Producer)?|After(?:Linked)?Payload(?:For)?|CancelFeedback|FeedbackPending)|"
    r"tunnel(?:Block|Unblock)(?:Upstream|Downstream)Payload|tunnel(?:SetPayloadBlocked|InputBlocked)|"
    r"tunnel_flow_(?:hooks|mode)_t|TunnelPressureFn|kTunnelFlow(?:Managed|Source|Default|Pause|Resume)|"
    r"fn(?:Pause|Resume)[UD]|tunnel(?:Default|Next|Prev)?(?:Upstream|Downstream)(?:Pause|Resume|Pressure)|"
    r"contextCreate(?:Pause|Resume)"
)
CALLBACK_NAME = rf"fn(?:Init|Est|Payload|Finish|PacketPause|PacketResume)[UD]|onLineCleanup|{PROGRESS_HOOK}"
DISPATCH_NAME = (
    r"tunnelDispatchFlow|tunnelchainDestroy|lineRegisterParticipant|lineCheckout|slot_storage|"
    r"lineSlotPhase|lineHasNormalSlot|lineRouteOffset|lineSlotMetadataEnd|lineDispatchSlotOffset|lineStateOffset|"
    r"kLineSlot(?:Fresh|Active|Retiring|Deferred|Transparent|Retired)|"
    r"line_(?:route|dispatch)_slot_[st]|dispatchSlot|bindDispatchSlot|resetDispatchSlot|resetIdlePacketSlot|"
    r"tunnel_dispatch(?:_frame|_entry)?_[st]|currentFrame|activeFrame|wakeProgress|checkProgress|"
    r"input_(?:storage|segment)_[st]|tunnel_flow_state_[st]|tunnel_input_[st]|slotInput|inputHeld|slotFlow|flowWorker|ensureFlow|"
    r"tunnelDefaultPressurePair|adapterDisabledPressurePair|tunnelValidateFlow|"
    r"flow_override_t|kFlow(?:Inherit|Manage|ExplicitRepeats|StartupReplay|Passive)|"
    r"kInput(?:Block|Hold|Replay|Callback|AllGates)|lineNeighbor|lineInput(?:Transport|IsStream|IsDatagram)|"
    r"dispatch(?:Input\w+|ResumeInput|ApplyInputResult)|"
    r"dispatchFlow\w*|dispatchMayRun|dispatchProducerHeld|dispatchSetInputGate|"
    r"dispatchCancelWakes|dispatchAdmitsNormal|lineHasRunnableEvents|slotHasEligibleInput|inputDrainable|"
    r"dispatch(?:Worker|Schedule(?:Action)?|Abort|FailInput|RecordFailure|CountFailure|ReportFailures|RequestBoundary|IsPressure|Notify)|"
    r"dispatch(?:FirstEvent|Enqueue|Unlink(?:Event)?|ReleaseBindings)|"
    r"dispatchUpdate(?:Input|ProducerLimits)|"
    r"dispatch(?:RunCallback|RunProgress|WakeProgress|RefreshProgress|CancelProgress|ReleaseInput|RevokeSlot)"
)
DISPATCH_MEMBER = (
    r"packet_lines|lifetime_holds|allocation_refs|"
    r"participant_count|slot_count|slot_bytes|backlog_count|pending_init|default_budget|blocked_inputs|"
    r"ready_receivers|progress_(?:slots|link|ready)|feedback_waiters|close_item|dispatch_link|dispatch_queue"
)
OWNER_HELPER = (
    r"tunnel(?:NextUpstream|PrevDownstream)(?:Init|Est|Payload|Finish)|"
    r"tunnelPacket(?:NextUpstream|PrevDownstream)(?:Pause|Resume)|"
    r"tunnelSubmitPayload|tunnelSelectUpstreamInit|"
    r"tunnelDiscardInput|tunnelRunCallback|tunnelRunRoot|tunnelTimerArm(?:Deadline)?|tunnelDefer|"
    r"tunnel(?:RequireControlInput|HoldPressure|Release(?:Startup)?InputThen)|"
    r"tunnel(?:WriteDrain|CheckListenerRead|YieldWriter|ConsumerPaused|RetryPending|Startup(?:Hold|Open))|"
    r"tunnelInput(?:Held|Gated|Releasing|HasItem|Bytes|AwaitingResume)?|"
    r"tunnel(?:ResumeInput|YieldInput|SetInputDrainable)|line(?:Resolve|Select)InputTransport|"
    r"tunnel(?:Hold|Release)(?:Upstream|Downstream)?Input|"
    r"tunnel(?:Produce|Write)(?:Upstream|Downstream)?|tunnelYield(?:Upstream|Downstream)?Producer|"
    r"tunnelCancel(?:Upstream|Downstream)?Retry|"
    r"tunnel(?:CloseFrom|CloseSide|CloseAfterInput|FailLine(?:WithCause)?|MakeTransparent|DeferFinish|CompleteFinish)|"
    r"tunnel(?:TryRejectOpen|SetOpenFailureRole|OpenFailure)|"
    r"tunnel(?:StartCloseDeadline|RequestTurn|CancelNotify|Notified|PressureChanged|RetainDrain)|"
    r"tunnelNotify(?:Pending|Delivery(?:OrParked)?|Idle|Init|Pressure|Capacity|Writable|GateOpen|ReaderGone|OutputSealed)"
)
OBSOLETE_CANDIDATE = re.compile(rf"\b(?:{OBSOLETE_HOOK}|{OBSOLETE_API})\b")
TUNNEL_CANDIDATE = re.compile(
    rf"\b(?:dispatch|producers|{CALLBACK_NAME}|{DISPATCH_NAME}|{DISPATCH_MEMBER}|{OWNER_HELPER})\b"
)
# Match retired names even when passed as function pointers.
OBSOLETE_REFERENCE = re.compile(
    rf"\b({OBSOLETE_API})\b|"
    rf"(?:->|\.)\s*({OBSOLETE_HOOK})\b|"
    rf"\bTunnelProgressFn\s+(?:\w+\s*,\s*)*({OBSOLETE_HOOK})(?=\s*[,;=])|"
    rf"(?m:^[ \t]*#[ \t]*define[ \t]+({OBSOLETE_HOOK})[ \t]+(?:{PROGRESS_HOOK})\b)"
)
PRIVATE_HEADER = re.compile(
    r'(?m)^[ \t]*(#)[ \t]*include[ \t]*[<"](?:[^"<>\n]*/)?(tunnel_(?:flow|dispatch|route|input)_internal\.h)[>"]'
)
INDEX = r"\s*\[(?:[^;\[\]{}]|\[[^;\[\]{}]*\])*\]"
CALLBACK_FIELD = re.compile(rf"(?:->|\.)\s*({CALLBACK_NAME})\b")
HANDLER_ASSIGNMENT = re.compile(r"\s*=(?!=)\s*")
CORE_DISPATCH = re.compile(
    rf"\b({DISPATCH_NAME})\b|(?:->|\.)\s*(?:({DISPATCH_MEMBER})\b|directions{INDEX}\s*\.\s*(producers)\b)|"
    r"\bdispatch\s*(?:\)\s*)*(?:->|\.)\s*(active|wakes)\b"
)
# Only the first argument of these helpers names the owner. Resolved targets
# and documented owner handles can legitimately differ from the active slot.
NEIGHBOR_OWNER = re.compile(
    rf"\b({OWNER_HELPER})\s*\(\s*(?:\(\s*(?:\*\s*)?)*\w+(?:\s*\)|{INDEX}|\s*(?:->|\.)\s*\w+)*"
    r"\s*(?:->|\.)\s*(?:prev|next)\s*(?:\)\s*)*,"
)


# Audit each raw callback registration by path, enclosing function, API and callback.
# Each row allows a single call. Replacing a callback, changing its enclosing
# function or path, adding a second call or leaving a stale exception fails.
REVIEWED_ROOTS = {
    # Worker, packet, shared session and detached timers. tunnel_wake.c owns managed timers.
    "wtimerAdd": (
        ("tunnels/AuthenticationClient/common/ledger_store.c", "authenticationclientLedgerStart", "ledgerFlushTimer"),
        ("tunnels/AuthenticationClient/common/progress.c", "authenticationclientScheduleReconnect",
         "authenticationclientReconnectTimerCallback"),
        ("tunnels/AuthenticationClient/instance/start.c", "authenticationclientStartPingTimer",
         "authenticationclientPingTimerCallback"),
        ("tunnels/AuthenticationServer/instance/start.c", "authenticationserverTunnelOnStart",
         "authenticationserverSaveTimerCallback"),
        ("tunnels/AuthenticationServer/instance/start.c", "authenticationserverTunnelOnStart",
         "authenticationserverLiveTimerCallback"),
        ("tunnels/AuthenticationServer/instance/start.c", "authenticationserverTunnelOnStart",
         "authenticationserverSessionExpiryTimerCallback"),
        ("tunnels/Internals/EnetCommon/src/session.c", "enetSessionCreate", "sessionTimerCallback"),
        ("tunnels/Internals/KcpCommon/src/session.c", "kcpSessionCreate", "timerCallback"),
        ("tunnels/Internals/UserController/instance/start.c", "usercontrollerStartWorkerTimer",
         "usercontrollerSweepTimerCallback"),
        ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorArmWorkerTimer",
         "packetgeneratorWorkerTimerCallback"),
        ("tunnels/PacketsToStream/instance/start.c", "packetstostreamStartWorkerTimer",
         "packetstostreamHeartbeatTimerCallback"),
        ("tunnels/WireGuardClient/instance/start.c", "wireguardclientTunnelOnStart", "tick"),
        ("tunnels/WireGuardServer/instance/start.c", "wireguardserverTunnelOnStart", "wireguardserverTick"),
        ("ww/net/async_dns.c", "asyncdnsArmTimer", "asyncdnsTimerCallback"),
        ("ww/net/traffic_shaper.c", "trafficshaperSchedulePacket", "trafficshaperPacketTimer"),
        ("ww/net/tunnel_wake.c", "armTimer", "fireTimer"),
    ),
    "wtimerAddDeadline": (
        ("tunnels/AuthenticationClient/common/sync.c", "authenticationclientStartSyncTimer",
         "authenticationclientSyncTimerCallback"),
        ("tunnels/Internals/GnsCommon/src/session.c", "gnsSessionCreate", "sessionTimerCallback"),
        ("tunnels/Internals/MuxCommon/src/credit/clock.c", "muxArmDeadline", "muxDeadlineExpired"),
        ("tunnels/PacketsToStream/common/helpers.c", "packetstostreamArmTimeoutTimer",
         "packetstostreamTimeoutTimerCallback"),
        ("tunnels/Internals/spare_refill.h", "spareScheduleRetry", "spareRetryTimerFired"),
        ("tunnels/VmessServer/common/auth.c", "authArmWorker", "authWorkerTimer"),
        ("tunnels/VmessServer/common/auth.c", "authRetryBuild", "authBuildRetryTimer"),
        ("ww/net/close_drain.h", "closeDrainArm", "closeDrainTimerCallback"),
        ("ww/net/tunnel_wake.c", "armTimer", "fireTimer"),
    ),
    # Worker batches, packet publication, provider submission and the dispatcher itself.
    "wloopDefer": (
        ("tunnels/HttpClient/common/split.c", "splitQueueClose", "splitCloseDeferred"),
        ("tunnels/HttpServer/common/split.c", "splitQueueRetired", "splitCloseDeferred"),
        ("tunnels/Internals/ConnectionStripeCommon/src/stripe.c", "stripeAbortGroup", "stripeFinishDeferred"),
        ("tunnels/Internals/ConnectionStripeCommon/src/stripe.c", "stripePump", "stripeWake"),
        ("tunnels/Internals/DomainResolver/common/helpers.c", "scheduleReplay", "replayPending"),
        ("tunnels/Internals/DomainResolver/common/transport.c", "domainresolverTransportResolve",
         "dnsTransportRunQuery"),
        ("tunnels/Internals/MuxCommon/src/mux_deferred_close.c", "muxDeferredClosesSchedule",
         "muxDeferredClosesOnWake"),
        ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorWakeWorker", "packetgeneratorSendReadyPackets"),
        ("tunnels/PacketsToConnection/common/netif.c", "ptcFlushScopedOutput", "ptcFlushScopedOutput"),
        ("tunnels/PacketsToConnection/common/netif.c", "ptcQueueScopedOutput", "ptcFlushScopedOutput"),
        ("tunnels/PacketsToStream/common/helpers.c", "packetstostreamScheduleRecreateOutputLine", "retryOutputLine"),
        ("tunnels/ReverseServer/common/matching.c", "oldestUser", "retryMatching"),
        ("tunnels/ReverseServer/common/matching.c", "retryMatching", "retryMatching"),
        ("tunnels/StreamToPackets/upstream/payload.c", "schedulePublication", "streamtopacketsContinueInput"),
        ("tunnels/WireGuardServer/common/output.c", "scheduleOutput", "wireguardserverFlushOutput"),
        ("ww/net/traffic_shaper.c", "trafficshaperSchedulePacket", "trafficshaperContinuePacket"),
        ("ww/net/tunnel_dispatch.c", "driveNormal", "resumeDispatch"),
        ("ww/net/tunnel_wake.c", "tunnelDefer", "runWake"),
    ),
    # Shared idle tables expire entries on the owner worker. Protocol probes enter a frame.
    "localidletableCreateItem": (
        ("tunnels/Internals/ConnectionStripeCommon/src/stripe.c", "stripeSessionCreate", "stripeSessionExpired"),
        ("tunnels/Internals/ConnectionStripeCommon/src/stripe.c", "stripeStartDrain", "stripeSessionExpired"),
        ("tunnels/Internals/ConnectionStripeCommon/src/stripe.c", "connectionstripeServerInit", "stripePendingExpired"),
        ("tunnels/Internals/TcpAdapterCommon/src/adapter_io.c", "tcpAdapterAttach", "expireConnection"),
        ("tunnels/Internals/TcpAdapterCommon/src/close_linger.c", "onLingerWriteComplete", "onLingerExpire"),
        ("tunnels/Internals/TcpAdapterCommon/src/close_linger.c", "tcpAdapterBeginCloseLinger", "onLingerExpire"),
        ("tunnels/KeepAliveClient/common/helpers.c", "keepaliveclientCreateIdleItem", "keepaliveclientProbeExpired"),
        ("tunnels/MuxClient/common/keepalive.c", "muxclientCreateKeepaliveItem", "muxclientKeepaliveExpired"),
        ("tunnels/MuxServer/common/helpers.c", "muxserverArmChildIdle", "muxserverOnChildIdleExpire"),
        ("tunnels/PreConnectClient/common/spare.c", "preconnectclientOpenSpare", "preconnectclientOnUnusedSpareExpire"),
        ("tunnels/PreConnectServer/upstream/init.c", "preconnectserverTunnelUpstreamInit",
         "preconnectserverOnWaitExpire"),
        ("tunnels/ReverseClient/common/pair.c", "reverseclientOpenPair", "reverseclientExpireSpare"),
        ("tunnels/UdpConnector/common/line_state.c", "udpconnectorLinestateInitialize",
         "udpconnectorOnIdleConnectionExpire"),
        ("tunnels/UdpListener/common/dynamic_endpoint.c", "udplistenerOnDynamicEndpointRead",
         "udplistenerOnConnectionExpire"),
        ("tunnels/UdpListener/common/helpers.c", "resolvePeer", "udplistenerOnConnectionExpire"),
        ("ww/net/tunnel_dispatch.c", "beginClose", "closeExpired"),
    ),
    # Mux transfers its existing deadline to the detached service at CID retirement.
    "idle->cb": (
        ("tunnels/Internals/MuxCommon/src/reactive/retention.c", "muxReactiveUnlink", "expireService"),
    ),
    # Socket data callbacks use owner or drain entry. Terminal events and detached linger have separate lifetimes.
    "socketacceptorRegister": (
        ("tunnels/TcpListener/instance/create.c", "tcplistenerTunnelCreate", "tcplistenerOnInboundConnected"),
        ("tunnels/UdpListener/instance/create.c", "udplistenerTunnelCreate", "onUdpListenerFilteredPayloadReceived"),
    ),
    "wioAdd": (
        ("ww/net/async_dns.c", "asyncdnsSockStateCallback", "asyncdnsIoCallback"),
    ),
    "wioSetCallBackAccept": (
        ("ww/managers/socket_manager.c", "createTcpListener", "callback"),
    ),
    "wioSetCallBackClose": (
        ("tunnels/Internals/TcpAdapterCommon/src/adapter_io.c", "tcpAdapterAttach", "onSocketLoss"),
        ("tunnels/Internals/TcpAdapterCommon/src/close_linger.c", "tcpAdapterBeginCloseLinger", "onLingerClose"),
        ("tunnels/UdpConnector/common/socket.c", "udpconnectorOpenSocket", "udpconnectorOnSocketClose"),
        ("tunnels/UdpListener/common/dynamic_endpoint.c", "udplistenerDynamicEndpointOpen",
         "udplistenerOnDynamicEndpointClose"),
        ("ww/managers/socket_manager.c", "publishEndpoint", "onListenerSocketClose"),
    ),
    "wioSetCallBackConnect": (
        ("tunnels/TcpConnector/upstream/init.c", "tcpconnectorBeginConnect", "tcpconnectorOnOutBoundConnected"),
    ),
    "wioSetCallBackRead": (
        ("tunnels/Internals/TcpAdapterCommon/src/close_linger.c", "tcpAdapterBeginCloseLinger", "onLingerRead"),
        ("tunnels/TcpConnector/common/helpers.c", "startConnected", "tcpAdapterOnRead"),
        ("tunnels/TcpListener/common/helpers.c", "startConnection", "tcpAdapterOnRead"),
        ("tunnels/UdpConnector/common/socket.c", "udpconnectorOpenSocket", "udpconnectorOnSocketRecvFrom"),
        ("tunnels/UdpListener/common/dynamic_endpoint.c", "udplistenerDynamicEndpointOpen",
         "udplistenerOnDynamicEndpointRead"),
        ("ww/managers/socket_manager.c", "startUdpListener", "read_cb"),
    ),
    "wioSetCallBackReadEOF": (
        ("tunnels/Internals/TcpAdapterCommon/src/adapter_io.c", "tcpAdapterAttach", "onReadEOF"),
        ("tunnels/Internals/TcpAdapterCommon/src/close_linger.c", "tcpAdapterBeginCloseLinger",
         "onLingerWriteComplete"),
    ),
    "wioSetCallBackWrite": (
        ("tunnels/Internals/TcpAdapterCommon/src/adapter_io.c", "armWrite", "tcpAdapterOnWriteComplete"),
        ("tunnels/Internals/TcpAdapterCommon/src/close_linger.c", "tcpAdapterBeginCloseLinger",
         "onLingerWriteComplete"),
    ),
    # Worker handoffs include the cleanup callback when the API takes one.
    "sendWorkerMessageForceQueueBestEffort": (
        ("tunnels/AuthenticationClient/common/users_api.c", "authenticationclientRequestPull",
         "authenticationclientRequestPullOnWorker0"),
        ("tunnels/AuthenticationClient/common/users_api.c", "authenticationclientRequestPush",
         "authenticationclientRequestPushOnWorker0"),
    ),
    "sendWorkerMessageForceQueueBestEffortWithCleanup": (
        ("tunnels/IpManipulator/common/helpers.c", "ipmanipulatorScheduleCapturedPacketReuse",
         "ipmanipulatorRecycleCapturedPacketOnWorker,ipmanipulatorCleanupCapturedPacketReuse"),
        ("tunnels/StreamToPackets/common/ownership.c", "streamtopacketsQueueSelectedWrite",
         "streamtopacketsWriteSelectedLineOnWorker,streamtopacketsCleanupSelectedWrite"),
        ("ww/managers/socket_manager.c", "postUdpWriteFrom", "runUdpWriteCallback,cleanupUdpWriteDispatch"),
    ),
    "sendWorkerMessageForceQueueRetainOnRefusal": (
        ("tunnels/ConnectionToPackets/downstream/payload.c", "ctpInjectPublish",
         "ctpInjectPacketOnWorker,ctpInjectPacketCleanup"),
        ("tunnels/StreamToPackets/common/ownership.c", "streamtopacketsQueueEvictedCloses",
         "streamtopacketsCloseEvictedLineOnWorker,streamtopacketsCleanupEvictedLine"),
        ("ww/net/pipe_tunnel.c", "pipeToWithReservation", "pipeOnInit,cleanupQueuedPipeMessage"),
    ),
    "sendWorkerMessageForceQueueWithCleanup": (
        ("tunnels/AuthenticationClient/common/progress.c", "authenticationclientScheduleReconnect",
         "reconnectOnWorker0,reconnectCancelled"),
        ("tunnels/AuthenticationClient/common/users_api.c", "authenticationclientRequestFirstUsagePush",
         "authenticationclientFirstUsagePushOnWorker0,NULL"),
        ("tunnels/AuthenticationClient/instance/start.c", "authenticationclientTunnelOnStart",
         "authenticationclientStartOnWorker0,NULL"),
        ("tunnels/ConnectionToPackets/common/netif.c", "ctpNetifOutput", "callback,cleanup"),
        ("tunnels/Internals/GnsCommon/src/port.c", "portPostWake", "portWakeOnWorker,portWakeCancelled"),
        ("tunnels/Internals/UserController/common/helpers.c", "usercontrollerPostRecheck",
         "usercontrollerRecheckOnWorker,usercontrollerRecheckCanceled"),
        ("tunnels/Internals/UserController/instance/start.c", "usercontrollerTunnelOnStart",
         "usercontrollerStartWorkerTimer,NULL"),
        ("tunnels/Internals/WireGuardCommon/src/dispatch.c", "wireguardDispatch", "execute,cancel"),
        ("tunnels/IpManipulator/common/tricks/smugglefin/trick.c", "smugglefintrickDownstreamPayload",
         "smugglefintrickRunHandoffMessage,smugglefintrickCleanupHandoffMessage"),
        ("tunnels/PacketGenerator/instance/start.c", "packetgeneratorTunnelOnStart", "packetgeneratorStartWorker,NULL"),
        ("tunnels/PacketsToConnection/common/netif.c", "ptcNetifOutput", "ptcEmitPacketOnWorker,ptcEmitPacketCleanup"),
        ("tunnels/PacketsToConnection/common/source_scope.c", "acknowledge", "complete,completeCanceled"),
        ("tunnels/PacketsToConnection/common/source_scope.c", "retireWorker", "retireAfterCleanup,canceled"),
        ("tunnels/PacketsToConnection/common/source_scope.c", "ptcRetireSourceRange", "retireWorker,canceled"),
        ("tunnels/PacketsToStream/instance/start.c", "packetstostreamTunnelOnStart",
         "packetstostreamStartWorkerTimer,NULL"),
        ("tunnels/Internals/spare_refill.h", "spareRefill", "spareOpenReceived,spareOpenCanceled"),
        ("tunnels/PreConnectClient/common/refill.c", "preconnectclientRequestRefillOnWorker",
         "preconnectclientRefillMessageReceived,NULL"),
        ("tunnels/ReverseClient/common/spare_pool.c", "reverseclientQueueInitialRefill",
         "reverseclientInitialRefillReceived,reverseclientInitialRefillCanceled"),
        ("tunnels/ReverseServer/common/matching.c", "requestSpare", "provideSpare,cancelPairingNotification"),
        ("tunnels/TesterClient/common/helpers.c", "testerclientScheduleCompletedStreamClose",
         "testerclientCloseOnWorker,NULL"),
        ("tunnels/VmessServer/common/auth.c", "authQueueWorker", "authPumpTask,authPumpCancelled"),
        ("tunnels/VmessServer/common/auth.c", "authRequestBuild", "authBuildTask,authBuildCancelled"),
        ("ww/net/line.c", "lineDeliverDnsResult", "lineRunDnsResult,lineCancelDnsResult"),
        ("ww/net/packet_affinity.c", "packetAffinitySchedule", "packetAffinityRun,packetAffinityCancel"),
        ("ww/net/packet_tunnel.c", "packettunnelQueueInit", "packettunnelInitOnWorker,NULL"),
        ("ww/net/pipe_tunnel.c", "pipePost", "receive,cleanupQueuedPipeMessage"),
        ("ww/managers/socket_manager.c", "udpsockRetire", "drainRetiredUdpSocket,NULL"),
        ("ww/managers/socket_manager.c", "runUdpWriteCallback", "runUdpWriteReceipt,cleanupUdpWriteDispatch"),
    ),
    "sendWorkerMessageTimed": (
        ("tunnels/PacketCounter/instance/start.c", "packetcounterTunnelOnStart", "packetcounterReportTimerTask"),
    ),
    "sendWorkerMessageTimedRetainOnRefusal": (
        ("tunnels/SpeedTestClient/instance/start.c", "speedtestclientTunnelOnStart",
         "speedtestclientStartStream,speedtestclientCleanupStartStream"),
        ("tunnels/TesterClient/instance/start.c", "testerclientTunnelOnStart", "testerclientStartWorker,NULL"),
    ),
    "sendWorkerMessageTimedWithCleanup": (
        ("ww/net/line.c", "lineSubmitTask", "lineRunScheduledTask,lineCleanupScheduledTask"),
        ("tunnels/IpManipulator/common/helpers.c", "ipmanipulatorSchedulePrestartTimeout",
         "ipmanipulatorReleasePendingPrestartOnWorker,ipmanipulatorCleanupPendingPrestartMessage"),
        ("tunnels/IpManipulator/common/helpers.c", "ipmanipulatorScheduleCaptureTimeout",
         "ipmanipulatorReleasePendingCaptureOnWorker,ipmanipulatorCleanupPendingCaptureMessage"),
        ("tunnels/IpManipulator/common/helpers.c", "ipmanipulatorDelayBarrierSchedule",
         "ipmanipulatorDelayBarrierRunTimer,ipmanipulatorDelayBarrierCleanupTimer"),
        ("tunnels/IpManipulator/common/tricks/echsnitrick/trick.c", "echsnitrickScheduleOriginalRelease",
         "echsnitrickRunDelayedOriginalRelease,echsnitrickCleanupDelayedOriginalRelease"),
        ("tunnels/IpManipulator/common/tricks/overlapsni/trick.c", "overlapsnitrickScheduleHoldTimeout",
         "overlapsnitrickRunHoldTimeout,overlapsnitrickCleanupHoldTimeout"),
        ("tunnels/IpManipulator/common/tricks/smugglefin/trick.c", "smugglefintrickScheduleQueuedRelease",
         "smugglefintrickRunDelayedRelease,smugglefintrickCleanupDelayedRelease"),
        ("tunnels/IpManipulator/common/tricks/synfinsni/trick.c", "synfinsnitrickScheduleHoldTimeout",
         "synfinsnitrickRunHoldTimeout,synfinsnitrickCleanupHoldTimeout"),
    ),
    "sendWorkerMessageWithCleanup": (
        ("ww/managers/socket_manager.c", "distributeSocket", "runAcceptedSocketCallback,cleanupAcceptedSocketDispatch"),
        ("ww/managers/socket_manager.c", "postUdpPayload", "runUdpPayloadCallback,cleanupUdpPayloadDispatch"),
    ),
}

RAW_REGISTRATION = re.compile(
    r"\b(?:wtimerAdd\w*|weventSetCallBack|wloopDefer|widleAdd|(?:local)?idletableCreateItem|"
    r"wloopPost(?:Control)?Event|wioMakeDeferredEvent|"
    r"wioAdd|wioSetHeartBeat|wioSetCallBack\w+|wloopCreateTcp(?:Server(?:WithOptions)?|Client)|"
    r"w(?:Read|Write|accept|connect|Recv(?:From)?|Send(?:To)?)|sendWorkerMessage\w*)\b"
)
# Check the tunnel-side choice of callback. The runtime declares and implements these adapters.
TUNNEL_REGISTRATION = re.compile(
    RAW_REGISTRATION.pattern +
    r"|\b(?:socketacceptorRegister|workerResolveDomain(?:Service(?:Family)?)?Async|asyncdnsResolve(?:Family)?)\b"
)
IDLE_HANDLE = re.compile(r"\b(?:local_)?idle_item_t\s*\*\s*(\w+)")
IDLE_REBIND = re.compile(r"\b(\w+)\s*->\s*cb\s*=(?!=)\s*([^;]+);")
CALLBACK_INDEX = {
    "wloopDefer": 2, "wioSetHeartBeat": 2, "localidletableCreateItem": 3, "idletableCreateItem": 3,
    "socketacceptorRegister": 2, "workerResolveDomainAsync": 2, "workerResolveDomainServiceAsync": 4,
    "workerResolveDomainServiceFamilyAsync": 5, "asyncdnsResolve": 4, "asyncdnsResolveFamily": 5,
    "wRead": 2, "waccept": 2, "wconnect": 2, "wRecv": 2, "wRecvFrom": 2,
    "wWrite": 3, "wSend": 3, "wSendTo": 3, "wloopCreateTcpServer": 3,
    "wloopCreateTcpServerWithOptions": 3, "wloopCreateTcpClient": 3,
}


def registration_callbacks(masked, match):
    """Match the callback and, where present, its paired cleanup. Ignore whitespace and comments."""
    api = match[0]
    first = CALLBACK_INDEX.get(api, 1)
    last = first + int(api.endswith(("WithCleanup", "RetainOnRefusal")) or api == "wloopCreateTcpClient")
    start = match.end()
    while start < len(masked) and masked[start].isspace():
        start += 1
    if masked[start:start + 1] != "(":
        return "<indirect>"
    start += 1
    depth = 0
    arg = 0
    for pos in range(start, len(masked)):
        char = masked[pos]
        if depth == 0 and char in ",)":
            if arg == last:
                return "".join(masked[start:pos].split())
            if char == ")":
                break
            arg += 1
            if arg <= first:
                start = pos + 1
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
    return "<unknown>"


def registrations(path, source):
    registration = TUNNEL_REGISTRATION if path.startswith("tunnels/") else RAW_REGISTRATION
    if not registration.search(source) and "idle_item_t" not in source:
        return
    masked = mask_source(source)
    definitions = find_function_definitions(masked)

    def site(match, api, callbacks):
        caller = next((name for name, spans in definitions.items()
                       if any(a <= match.start() < b for a, b in spans)), "<outside function>")
        return line_of(masked, match.start()), (path, caller, api, callbacks)

    for match in registration.finditer(masked):
        api = match[0]
        callbacks = registration_callbacks(masked, match)
        if api.startswith("wioSetCallBack") and callbacks == "NULL":
            continue
        yield site(match, api, callbacks)

    # Limit direct callback replacements to idle handles declared in this file.
    handles = set(IDLE_HANDLE.findall(masked))
    if handles:
        for match in IDLE_REBIND.finditer(masked):
            if match[1] in handles:
                yield site(match, "idle->cb", "".join(match[2].split()))


def registration_errors(path, source, remaining):
    if not (path.startswith(("tunnels/", "ww/net/")) or path == "ww/managers/socket_manager.c"):
        return
    for line, site in registrations(path, source):
        if site in remaining:
            remaining.remove(site)
            continue
        _, caller, api, callbacks = site
        yield (f"{path}:{line}: unreviewed {api} callback {callbacks} in {caller}. "
               "Use a managed tunnel wake or review the external callback's ownership and entry.")


def stale_registrations(remaining):
    for path, caller, api, callbacks in sorted(remaining):
        yield f"{path}: stale registration for {api} callback {callbacks} in {caller}."


def check_registration_examples():
    path = "tunnels/Test/common/timer.c"
    timer = "wtimerAdd(getLoop(a,b), /* timer */\n tick, 1, 1);"
    site = (path, "arm", "wtimerAdd", "tick")
    # Verify both directions. A changed call fails and leaves its old exception unused.
    for body, errors, stale in (
        (timer, 0, 0),
        (timer + timer, 1, 0),
        (timer.replace("tick", "other"), 1, 1),
        (timer.replace("wtimerAdd", "wtimerAddDeadline"), 1, 1),
        ("", 0, 1),
        ('/* wtimerAdd(...) */ log("wloopDefer"); wioSetCallBackRead(io, NULL);', 0, 1),
        ("save(&wtimerAddPeriod);", 1, 1),
        ("wloopDefer(loop, &item, callback, data);", 1, 1),
        ("localidletableCreateItem(table, key, data, expire, ttl);", 1, 1),
        ("wioSetCallBackRead(io, read);", 1, 1),
        ("wloopPostEvent(loop, &ev);", 1, 1),
        ("wloopPostControlEvent(loop, &ev);", 1, 1),
        ("wioMakeDeferredEvent(io, run);", 1, 1),
        ("local_idle_item_t *item; if (item->cb == expire) other->cb = run;", 0, 1),
        ("sendWorkerMessageTimedWithCleanup(wid, run, cancel, 0, a, b, c);", 1, 1),
        ("tunnelTimerArm(self, line, wake, 1, false, mode, run, arg);", 0, 1),
    ):
        source = f"void arm(void) {{ {body} }}"
        remaining = {site}
        found = list(registration_errors(path, source, remaining))
        if (len(found), len(list(stale_registrations(remaining)))) != (errors, stale):
            yield f"Raw registration example {body!r} gave {found!r} with {remaining!r} unused"
    for other_path, caller in ((path, "other"), ("ww/net/other.c", "arm")):
        source = f"void {caller}(void) {{ {timer} }}"
        if not list(registration_errors(other_path, source, {site})):
            yield f"Raw timer moved to {other_path} in {caller} escaped review"
    worker = (path, "post", "sendWorkerMessageWithCleanup", "run,cancel")
    post = "void post(void) { sendWorkerMessageWithCleanup(wid, run, other, a, b, c); }"
    if not list(registration_errors(path, post, {worker})):
        yield "A changed worker cancellation callback escaped review"
    for api, body in (
        ("socketacceptorRegister", "socketacceptorRegister(t, options, run);"),
        ("idle->cb", "struct { local_idle_item_t *idle; } *binding; binding->idle-> /* transferred */ cb = run;"),
        ("workerResolveDomainAsync", "workerResolveDomainAsync(wid, host, run, arg);"),
        ("workerResolveDomainServiceAsync", "workerResolveDomainServiceAsync(wid, host, port, type, run, arg);"),
        ("workerResolveDomainServiceFamilyAsync",
         "workerResolveDomainServiceFamilyAsync(wid, host, port, type, family, run, arg);"),
        ("asyncdnsResolve", "asyncdnsResolve(r, host, port, type, run, arg);"),
        ("asyncdnsResolveFamily", "asyncdnsResolveFamily(r, host, port, type, family, run, arg);"),
    ):
        source = f"void arm(void) {{ {body} }}"
        expected = (path, "arm", api, "run")
        if list(registrations(path, source)) != [(1, expected)]:
            yield f"{api} missed the registered callback"
        if not list(registration_errors(path, source.replace("run", "other"), {expected})):
            yield f"A changed {api} callback escaped review"


def violations(source: str, *, tunnel=True):
    # Filter by name alone. Comments can separate a member from its operator.
    if not OBSOLETE_CANDIDATE.search(source) and not (
        tunnel and (TUNNEL_CANDIDATE.search(source) or PRIVATE_HEADER.search(source))
    ):
        return
    masked = mask_source(source)
    for match in OBSOLETE_REFERENCE.finditer(masked):
        yield line_of(masked, match.start(match.lastindex)), match.group(match.lastindex)
    if not tunnel:
        return
    # Header names can be quoted. Check the original spelling, but only
    # for a real directive outside comments and string literals.
    for match in PRIVATE_HEADER.finditer(source):
        if masked[match.start(1)] == "#":
            yield line_of(masked, match.start(1)), match.group(2)
    for match in CALLBACK_FIELD.finditer(masked):
        if not HANDLER_ASSIGNMENT.match(masked, match.end()):
            yield line_of(masked, match.start(1)), match.group(1)
    for match in CORE_DISPATCH.finditer(masked):
        yield line_of(masked, match.start(match.lastindex)), match.group(match.lastindex)
    for match in NEIGHBOR_OWNER.finditer(masked):
        yield line_of(masked, match.start()), match.group(1)


def check_examples():
    # Packet bypass and unpublished rollback are both legal. Each line
    # owns its dispatch slots even when two lines use the same path.
    examples = [
        ("self->fnInitU = receive;\nself->fnFinishD = finish;", []),
        ("self->onRetryUpstream = write; t->onRetryDownstream = produce;", []),
        ("t->fnPacketPauseD = packetPause; t->fnPacketResumeU = packetResume;", []),
        ("t->onRetryUpstream(t, l);", [(1, "onRetryUpstream")]),
        ("save(t-> /* hook */\n onRetryDownstream);", [(2, "onRetryDownstream")]),
        ("if (t.onRetryDownstream == NULL) return;", [(1, "onRetryDownstream")]),
        ("(*t).fnPacketPauseU(t, l);", [(1, "fnPacketPauseU")]),
        ("t->onRetryDownstream = peer->onRetryDownstream;", [(1, "onRetryDownstream")]),
        ("s->flow->wire_paused = true; muxChildFlowSync(t, child, s->flow, open, d);", []),
        ("save(wakeProgress);", [(1, "wakeProgress")]),
        ("wakeProgress(flow);", [(1, "wakeProgress")]),
        ("save(&checkProgress);", [(1, "checkProgress")]),
        ("tunnel_dispatch_frame_t *frame = worker->dispatch.active;",
         [(1, "tunnel_dispatch_frame_t"), (1, "active")]),
        ("getCurrentWorker()->dispatch.active->parent;", [(1, "active")]),
        ("save((getCurrentWorker()->dispatch).active);", [(1, "active")]),
        ("list_empty(&worker->dispatch.wakes);", [(1, "wakes")]),
        ("dispatchCancelWakes(slot, mode);", [(1, "dispatchCancelWakes")]),
        ("if (dispatchAdmitsNormal(worker)) run();", [(1, "dispatchAdmitsNormal")]),
        ("if (lineHasRunnableEvents(l) || slotHasEligibleInput(slot)) return;",
         [(1, "lineHasRunnableEvents"), (1, "slotHasEligibleInput")]),
        ("if (tunnelDispatchHasRunnableEntries(l)) return;", []),
        ("if (inputDrainable(input)) run();", [(1, "inputDrainable")]),
        ("tunnelRunCallback(self->next, l, run, arg);", [(1, "tunnelRunCallback")]),
        ("tunnelRunRoot(self->prev, l, run, arg);", [(1, "tunnelRunRoot")]),
        ("tunnelTimerArm(self->next, l, w, ms, false, mode, run, arg);", [(1, "tunnelTimerArm")]),
        ("tunnelTimerArmDeadline(self->next, l, w, ms, mode, run, arg);", [(1, "tunnelTimerArmDeadline")]),
        ("tunnelDefer(self->prev, l, w, mode, run, arg);", [(1, "tunnelDefer")]),
        ("if (state->active) pump();", []),
        ("save(&currentFrame);", [(1, "currentFrame")]),
        ("if (tunnelRetryPending(self, line, up)) tunnelCancelRetry(self, line, up);", []),
        ("tunnelCancelUpstreamRetry(t, l); tunnelCancelDownstreamRetry(ls->owner, ls->line);", []),
        ("tunnelCancelRetry(\n ((ctx->self)-> /* neighbor */ prev), line, up);", [(1, "tunnelCancelRetry")]),
        ("tunnelCancelUpstreamRetry(t->next, l);", [(1, "tunnelCancelUpstreamRetry")]),
        ("tunnelCancelDownstreamRetry((*t).prev, l);", [(1, "tunnelCancelDownstreamRetry")]),
        ("if (tunnelRetryPending(owners[i]->next, line, up)) return;", [(1, "tunnelRetryPending")]),
        ("dispatchFlowPressure(t, l, true); save(dispatchFlowWait);",
         [(1, "dispatchFlowPressure"), (1, "dispatchFlowWait")]),
        ("tunnel_dispatch_entry_t *entry = dispatchFirstEvent(l);",
         [(1, "tunnel_dispatch_entry_t"), (1, "dispatchFirstEvent")]),
        ("dispatchAbort(l);", [(1, "dispatchAbort")]),
        ('#include "net/tunnel_input_internal.h"', [(1, "tunnel_input_internal.h")]),
        ("dispatchInputAcquire(l, up, cost);", [(1, "dispatchInputAcquire")]),
        ("tunnelInput(t->next, l, up);", [(1, "tunnelInput")]),
        ("tunnelResumeInput(ls->owner->prev, l, true);", [(1, "tunnelResumeInput")]),
        ("tunnelYieldInput(t, l, up); return kInputBlocked;", []),
        ("tunnelInputHasItem(t, l, up); inputForward(input);", []),
        ("tunnelFailLine(self, l);", []),
        ("tunnelFailLineWithCause(t->next, l, cause, 0);", [(1, "tunnelFailLineWithCause")]),
        ("tunnelSetOpenFailureRole(t->prev, l, role);", [(1, "tunnelSetOpenFailureRole")]),
        ("tunnelTryRejectOpen(t->next, l, cause, 0);", [(1, "tunnelTryRejectOpen")]),
        ("tunnelOpenFailure(t->prev, l);", [(1, "tunnelOpenFailure")]),
        ("tunnel_flow_state_t *x = slotFlow(l, t, d);", [(1, "tunnel_flow_state_t"), (1, "slotFlow")]),
        ("dispatchSetInputGate(l, t, d, kInputHold, true);", [(1, "dispatchSetInputGate"), (1, "kInputHold")]),
        ("if (slot->gates & kInputReplay) return;", [(1, "kInputReplay")]),
        ("flow_override_t mode = kFlowExplicitRepeats;", [(1, "flow_override_t"), (1, "kFlowExplicitRepeats")]),
        ("tunnelProduce(lineNeighbor(l, t, up), l, up);", [(1, "lineNeighbor")]),
        ('#include "net/tunnel_flow.h"', []),
        ('#include "net/tunnel_flow_internal.h"', [(1, "tunnel_flow_internal.h")]),
        ('/*\n#include <tunnel_dispatch_internal.h>\n*/', []),
        ("flowWorker(l); ensureFlow(l, t, d);", [(1, "flowWorker"), (1, "ensureFlow")]),
        ("if (tunnelDefaultPressurePair(t, up)) return;", [(1, "tunnelDefaultPressurePair")]),
        ("tunnelDecide(t, l, up, kTunnelDecisionManaged, false, &w, run, arg);", [(1, "tunnelDecide"), (1, "kTunnelDecisionManaged")]),
        ("list_empty(&line->directions[up].producers);", [(1, "producers")]),
        ("state->producers = NULL; dispatchUpdateProducerLimits(l, d);", [(1, "dispatchUpdateProducerLimits")]),
        ('log("t->flow[true].onResume"); /* dispatchFlowRetire(); wakeProgress(); */', []),
        ('/* tunnelCancelRetry(t->prev, l, up) */ log("save(&t->flow)"); // hooks.onPressure = copy', []),
        ('#include "net/tunnel_flow_advanced.h"', []),
        ("self->onLineCleanup = cleanup;", []),
        ("self->onLineCleanup(t, line, why);", [(1, "onLineCleanup")]),
        ("tunnelDeferFinish(t, line); tunnelCompleteFinish(t, line);", []),
        ("line->close_item = NULL;", [(1, "close_item")]),
        ("list_empty(&line->ready_receivers);", [(1, "ready_receivers")]),
        ("list_empty(&line->feedback_waiters);", [(1, "feedback_waiters")]),
        ("list_del(&l->dispatch_link); l->dispatch_queue = NULL;", [(1, "dispatch_link"), (1, "dispatch_queue")]),
        ("tunnelBypassLine(t, packet); lineReleaseUnregistered(unpublished);", []),
        ("if (l->is_packet_line && tunnelchainIsWorkerPacketLine(chain, l)) return;", []),
        ("lineRef(l); lineUnref(l); unsigned lifetime_holds = 0, allocation_refs = 0;", []),
        ("tunnelchainDestroy(tunnelGetChain(t));", [(1, "tunnelchainDestroy")]),
        ("save(&tunnelchainDestroy);", [(1, "tunnelchainDestroy")]),
        ("return chain->packet_lines[wid];", [(1, "packet_lines")]),
        ("return tunnelchainCheckedPacketLine(chain, wid, kPacketLineOptional);", []),
        ("l-> /* private */\n lifetime_holds = 0;", [(2, "lifetime_holds")]),
        ("atomicLoadU32Relaxed(&(*l).allocation_refs);", [(1, "allocation_refs")]),
        ('log("tunnelchainDestroy(chain)"); /* l->lifetime_holds */ // l->allocation_refs', []),
        ("lineRegisterCreator(l, t); lineTunnelIsAttached(l, t);", []),
        ("lineGetState(l, t); lineHasParticipants(l); tunnelIsEnabledForLine(t, l);", []),
        ("size_t slot_count = 2;", []),
        ("line-> /* private */ slot_count = 0;", [(1, "slot_count")]),
        ("lineCheckout(0, pools, 0, count);", [(1, "lineCheckout")]),
        ('log("tunnelDispatchFlow"); /* l->slot_storage */ // t->fnEstU', []),
        ("send(t->fnPayloadD);", [(1, "fnPayloadD")]),
        ("if (t.fnFinishU == NULL) return;", [(1, "fnFinishU")]),
        ("tunnelNextUpstreamPayload(t, l, buf); tunnelBlockDownstreamPayload(t, l);", [(1, "tunnelBlockDownstreamPayload")]),
        ("t->onProtocolProgress = resumeJob;", []),
        ("t->onProtocolProgress(t, l);", [(1, "onProtocolProgress")]),
        ("tunnelNotifyDelivery(t->next, l, up, false);", [(1, "tunnelNotifyDelivery")]),
        ("list_empty(&line->progress_slots);", [(1, "progress_slots")]),
        ("tunnelNextUpstreamPayload(t->prev, l, buf);", [(1, "tunnelNextUpstreamPayload")]),
        ("tunnelPacketPrevDownstreamPause(\n self-> /* neighbor */ next, l);",
         [(1, "tunnelPacketPrevDownstreamPause")]),
        ("tunnelSubmitPayload((ls->t->prev), l, true, buf, NULL, NULL);", [(1, "tunnelSubmitPayload")]),
        ("tunnelSelectUpstreamInit(t->next, l, entry);", [(1, "tunnelSelectUpstreamInit")]),
        ("tunnelHoldUpstreamInput(t->prev, l);", [(1, "tunnelHoldUpstreamInput")]),
        ("tunnelHoldPressure(t->prev, l, true);", [(1, "tunnelHoldPressure")]),
        ("tunnelReleaseInputThen((ls->t->next), l, d, done);", [(1, "tunnelReleaseInputThen")]),
        ("tunnelWriteDrain(t->next, l, up);", [(1, "tunnelWriteDrain")]),
        ("tunnelYieldWriter(ls->t->prev, l, up);", [(1, "tunnelYieldWriter")]),
        ("tunnelYieldDownstreamProducer(t->prev, l);", [(1, "tunnelYieldDownstreamProducer")]),
        ("tunnelProduce(ls->t->next, l, true);", [(1, "tunnelProduce")]),
        ("tunnelRequireControlInput(t, l, false, true); tunnelReleaseInputThen(ls->t, ls->line, d, done);", []),
        ("tunnelRequireControlInput((t->next), l, d, true);", [(1, "tunnelRequireControlInput")]),
        ("tunnelReleaseStartupInputThen(t->prev, l, done);", [(1, "tunnelReleaseStartupInputThen")]),
        ("tunnelStartupHold(t, l); tunnelStartupOpen(t->prev, l, true);", [(1, "tunnelStartupOpen")]),
        ("tunnelCloseFrom(t->next, l);", [(1, "tunnelCloseFrom")]),
        ("tunnelUpstreamPayload(t, l, buf); tunnelSelectUpstreamInit(t, l, peer->prev);", []),
        ("tunnelPrevDownstreamPayload(ls->download_tunnel, ls->download_line, buf);", []),
        ('log("tunnelSubmitPayload(t->prev, l, ...)"); /* tunnelNextUpstreamInit(t->next, l); */', []),
        ("tunnelDispatchFlow(next, l, kind, true, buf, t);", [(1, "tunnelDispatchFlow")]),
        ("save(tunnelSetPayloadBlocked);", [(1, "tunnelSetPayloadBlocked")]),
        ("memoryCopy(dst->slot_storage,\n src->slot_storage, n);",
         [(1, "slot_storage"), (2, "slot_storage")]),
        ("l->participant_count++;", [(1, "participant_count")]),
        ("line->\n slot_count = 0;", [(2, "slot_count")]),
        ("line.backlog_count = 0; line.default_budget = NULL;", [(1, "backlog_count"), (1, "default_budget")]),
        ("lineSlotPhase(l, t) == kLineSlotActive;", [(1, "lineSlotPhase"), (1, "kLineSlotActive")]),
        ("lineHasNormalSlot(l, t);", [(1, "lineHasNormalSlot")]),
        ("line_route_slot_t *r = (void *)(base + lineRouteOffset(n));",
         [(1, "line_route_slot_t"), (1, "lineRouteOffset")]),
        ("lineSlotMetadataEnd(n);", [(1, "lineSlotMetadataEnd")]),
        ("lineDispatchSlotOffset(n); lineStateOffset(n);", [(1, "lineDispatchSlotOffset"), (1, "lineStateOffset")]),
        ("line_dispatch_slot_t *x = dispatchSlot(l, t);", [(1, "line_dispatch_slot_t"), (1, "dispatchSlot")]),
        ("line->slot_bytes = 0;", [(1, "slot_bytes")]),
        ("bindDispatchSlot(l, t);", [(1, "bindDispatchSlot")]),
        ("resetDispatchSlot(x); resetIdlePacketSlot(l, x);", [(1, "resetDispatchSlot"), (1, "resetIdlePacketSlot")]),
    ]
    # Apply the same obsolete-name checks to runtime and fixture code.
    shared = [
        ("t->onRetryUpstream = tunnelCancelDownstreamWriter;", [(1, "tunnelCancelDownstreamWriter")]),
        ("t->onRetryUpstream = tunnelCancelDownstreamRetry;", []),
        ("if (tunnelWriterPending(t, l, up)) return;", [(1, "tunnelWriterPending")]),
        ("save(&\n tunnelResumeOperation);", [(2, "tunnelResumeOperation")]),
        ("tunnel_resume_operation_t op = kTunnelResumeNone;",
         [(1, "tunnel_resume_operation_t"), (1, "kTunnelResumeNone")]),
        ("case kTunnelResumeProducer:\ncase kTunnelResumeWriter:",
         [(1, "kTunnelResumeProducer"), (2, "kTunnelResumeWriter")]),
        ('log("tunnelResumeOperation"); /* tunnelCancelProducer */ // tunnelWriterPending', []),
        ("my_tunnelWriterPending = true; tunnelCancelWriterJob(t, line);", []),
    ]
    for name in ("payloadAdmissionU", "payloadAdmissionD", "tunnelWakePayload", "tunnel_payload_admission_t",
                 "tunnel_payload_plan_t", "tunnel_readiness_t", "kPayloadReady", "kPayloadBlocked", "kPayloadImpossible",
                 "tunnel_feedback_wait_t", "tunnel_decision_kind_t", "tunnelAfterLinkedPayloadFor",
                 "tunnelContinueProducer", "tunnelInputBlocked", "tunnelUnblockUpstreamPayload", "tunnelManageInput", "tunnelManageRelayInput", "tunnelRelayInput", "tunnelPressurePending",
                 "kTunnelDecisionPressure", "tunnel_flow_hooks_t", "tunnel_flow_mode_t", "TunnelPressureFn",
                 "fnPauseU", "fnResumeD", "tunnelNextUpstreamPause", "tunnelDownstreamResume", "tunnelResumePending"):
        shared.append((f"save({name});", [(1, name)]))
    for role in ("Producer", "Writer", "Resume"):
        for direction in ("", "Upstream", "Downstream"):
            helper = f"tunnelCancel{direction}{role}"
            shared.append((f"save(\n &{helper});", [(2, helper)]))
    # Old member spellings are forbidden even as registration targets.
    # A local function with the same name can still be registered.
    for suffix in ("Produce", "Writable", "Resume", "Pressure"):
        field = "on" + suffix
        shared.extend([
            (f"t->flow[up].{field} = run;", [(1, field)]),
            (f"hooks->{field}(t, l);", [(1, field)]),
            (f"tunnel_t h = {{.{field} = run}};", [(1, field)]),
            (f"TunnelProgressFn {field};", [(1, field)]),
            (f"TunnelProgressFn onRetryUpstream, {field};", [(1, field)]),
            (f"#define {field} onRetryUpstream", [(1, field)]),
            (f"TunnelProgressFn {field}(void) {{ return write; }}", []),
            (f"void {field}(void); {field}(); t->onRetryUpstream = {field};", []),
            (f'log("hooks->{field}"); /* self->flow[true].{field} = handler; */', []),
        ])
    core = [
        ("line->lifetime_holds = 0; atomicLoadU32Relaxed(&line->allocation_refs);", []),
        ("chain->packet_lines[wid] = NULL; tunnelchainDestroy(chain);", []),
    ]
    for tunnel, cases in ((True, examples + shared), (False, core + shared)):
        for source, expected in cases:
            found = list(violations(source, tunnel=tunnel))
            if found != expected:
                yield f"Policy example ({tunnel=}) {source!r} gave {found!r}, expected {expected!r}"


def main() -> int:
    failures = list(check_examples())
    failures.extend(check_registration_examples())
    remaining = {(path, caller, api, callbacks) for api, sites in REVIEWED_ROOTS.items()
                 for path, caller, callbacks in sites}
    if len(remaining) != sum(map(len, REVIEWED_ROOTS.values())):
        failures.append("Duplicate raw registration in REVIEWED_ROOTS.")
    paths = (path for root in ("tunnels", "ww", "tests") for path in sorted((ROOT / root).rglob("*")))
    for path in paths:
        if path.suffix not in {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp"} or not path.is_file():
            continue
        # Some bundled lwIP headers have non-UTF-8 comments. Keep their line
        # boundaries and scan the C identifiers in those files as well.
        source = path.read_text(encoding="utf-8", errors="replace")
        failures.extend(registration_errors(path.relative_to(ROOT).as_posix(), source, remaining))
        for line, field in violations(source, tunnel=path.relative_to(ROOT).parts[0] == "tunnels"):
            if re.fullmatch(OWNER_HELPER, field):
                failures.append(
                    f"{path.relative_to(ROOT)}:{line}: {field} uses a neighbor as the owner. "
                    "Pass the tunnel that owns the operation."
                )
                continue
            failures.append(
                f"{path.relative_to(ROOT)}:{line}: forbidden access to {field}. "
                "use the public directional or line lifecycle helpers"
            )
    failures.extend(stale_registrations(remaining))
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Tunnel dispatch checks passed. All raw callback registrations match the reviewed inventory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
