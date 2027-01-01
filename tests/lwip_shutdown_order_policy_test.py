#!/usr/bin/env python3
"""Pin the ordering barriers that make process-level lwIP teardown safe. CTest:
waterwall.lwip_shutdown_order_policy."""

import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wwtest.source_policy import ROOT, analyze, resolve_function  # noqa: E402


def read_source(rel_path):
    with open(os.path.join(ROOT, rel_path), "r", encoding="utf-8") as handle:
        return handle.read()


def function_body(rel_path, function):
    content = read_source(rel_path)
    errors = []
    span = resolve_function(content, rel_path, function, "lwIP shutdown", errors)
    if span is None:
        raise AssertionError("\n".join(errors))
    return analyze(content)[0][span[0]:span[1]]


def require_order(body, tokens, description):
    cursor = 0
    for token in tokens:
        position = body.find(token, cursor)
        if position < 0:
            raise AssertionError("%s: missing or out-of-order token %r" % (description, token))
        cursor = position + len(token)


def main():
    exit_body = function_body("ww/instance/global_state.c", "globalstateRunShutdownSequence")
    require_order(
        exit_body,
        (
            "applicationShutdownBeginCoordination(&context)",
            "signalmanagerRetireWakeup()",
            "nodemanagerQuiesceRequest(&context)",
            "workerRequestQuiesceWithContext(worker, &context)",
            "workerPerformQuiesce(getWorker(0), &context)",
            "globalstateRequireWorkerPhase(kWorkerLifecycleQuiesced)",
            "nodemanagerQuiesceWait(&context)",
            "workerRequestDrain(worker)",
            "workerPerformDrain(getWorker(0), &context)",
            "globalstateRequireWorkerPhase(kWorkerLifecycleDrained)",
            "nodemanagerStop(&context)",
            "workerRequestTeardown(worker)",
            "workerPerformTeardown(getWorker(0))",
            "globalstateRequireWorkerPhase(kWorkerLifecycleExited)",
            "workerJoin(worker)",
            "wwLwipShutdown()",
        ),
        "the controller must join all owners before shared lwIP finalization",
    )

    for bridge, prefix in (("PacketsToConnection", "ptc"), ("ConnectionToPackets", "ctp")):
        header = f"tunnels/{bridge}/include/{bridge}/structure.h"
        if re.search(r"\batomic_bool\s+accepting\s*;", read_source(header)) is None:
            raise AssertionError(f"{bridge} admission is not atomic")
        admission = function_body(header, f"{prefix}TunnelAccepting")
        if "atomicLoadExplicit(&state->accepting, memory_order_acquire)" not in admission:
            raise AssertionError(f"{bridge} does not acquire published startup state")
        start = function_body(f"tunnels/{bridge}/instance/start.c", f"{prefix}TunnelOnStart")
        if not re.search(r"atomicStoreExplicit\(&\w+->accepting, true, memory_order_release\)", start):
            raise AssertionError(f"{bridge} does not publish admission at Start")
        request = function_body(f"tunnels/{bridge}/instance/pre_stop.c", f"{prefix}TunnelOnQuiesceRequest")
        if not re.search(r"atomicStoreExplicit\(&\w+->accepting, false, memory_order_release\)", request):
            raise AssertionError(f"{bridge} does not close admission on quiesce request")

    worker_quiesce = function_body("ww/instance/worker.c", "workerPerformQuiesce")
    require_order(worker_quiesce,
                  ("wloopBeginQuiesce(worker->loop)", "tunnelDispatchQuiesce(worker)",
                   "wwLwipRuntimeQuiesceWorker(worker->wid)", "nodemanagerQuiesceWorker(worker->wid, context)",
                   "workerMessagesCleanupPending(worker)", "wloopQuiesceNormalWork(worker->loop)",
                   "workerPublishLifecycle(worker, kWorkerLifecycleQuiesced)"),
                  "worker hooks require closed dispatch and all worker work must settle before acknowledgment")
    worker_teardown = function_body("ww/instance/worker.c", "workerPerformTeardown")
    require_order(worker_teardown,
                  ("workerMessagesCloseAdmissionAndDetach", "workerMessagesDestroyDetached(queue)",
                   "wwLwipRuntimeDestroyWorker(worker->wid)", "wloopDestroy(&loop)", "workerDestroyPools(worker)"),
                  "engine release requires settled messages and live saved loop/pools")
    shared = function_body("ww/lwip/ww_lwip.c", "wwLwipShutdown")
    require_order(shared, ("wwLwipRuntimeFinalize()", "wwLwipEraseProtocolState()"),
                  "ISN secret must outlive every engine")

    payload_body = function_body("tunnels/PacketsToConnection/upstream/payload.c", "ptcTunnelUpstreamPayload")
    require_order(payload_body,
                  ("! ptcTunnelAccepting(t)", "packettunnelFinalizeChecksumRequest(",
                   "atomicIncU64Relaxed(&state->fragment_drops)",
                   "packetAffinityForward(state->input_affinity, l, buf)"),
                  "PTC validates and rejects fragments before assigning its consumer worker")
    owner_body = function_body("tunnels/PacketsToConnection/upstream/payload.c",
                               "ptcTunnelUpstreamPayloadAfterAffinity")
    require_order(owner_body,
                  ("! ptcTunnelAccepting(t)", "wwLwipRuntimeGet(lineGetWID(l))",
                   "wwLwipEngineEnter(engine, &previous)", "! ptcTunnelAccepting(t)",
                   "processV4(t, l, buf)"),
                  "PTC dispatch continuation rechecks admission before its flow owner's engine")
    ptc_stop = function_body("tunnels/PacketsToConnection/instance/stop.c", "ptcTunnelOnWorkerStop")
    require_order(ptc_stop, ("ptcDrainOwnedLinesOnCurrentWorker(t, wid)", "ptcDestroyWorkerRoute(t, wid)"),
                  "PTC must finish owned lines before removing their route")
    ctp_stop = function_body("tunnels/ConnectionToPackets/instance/stop.c", "ctpTunnelOnWorkerStop")
    require_order(ctp_stop, ("ctpDrainTerminalLinesOnCurrentWorker(t, wid)", "ctpDetachWorkerLines(t, wid)",
                            "ctpDestroyWorkerNetif(t, wid)"),
                  "CTP must detach borrowed-line PCBs before removing their netif")

    print("lwIP shutdown ordering policy passed.")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as error:
        print("FAIL: %s" % error, file=sys.stderr)
        sys.exit(1)
