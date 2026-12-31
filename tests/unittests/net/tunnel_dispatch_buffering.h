#pragma once

#include "tunnel_progress.h"

/* waterwall.tunnel_dispatch_unit. The worker and pooled A → B → C → D → E
 * path come from the parent fixture. Watch both admission and actual entry. */
static bool reblock_in_replay;

static void parkDuringCall(tunnel_t *t, line_t *line)
{
    tunnelUpstreamPayload(t, line, payload(line, 'a')); // Already runnable when blocked.
    tunnelHoldUpstreamInput(t, line);
    tunnelUpstreamPayload(t, line, payload(line, 'b'));
}

static void holdOnFeedback(tunnel_t *t, line_t *line)
{
    twfRecord(&events, 'p');
    tunnelHoldUpstreamInput(t, line);
}

static input_result_t watchReplay(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (sbufGetRawPtr(buf)[0] == '!')
    {
        lineReuseBuffer(line, buf);
        parkDuringCall(t, line);
        return kInputReady;
    }
    if (consume(line, buf) == 'a' && reblock_in_replay)
    {
        tunnelUpstreamPayload(t, line, payload(line, 'd'));
        tunnelDownstreamEst(t, line);
    }
    return kInputReady;
}

static void observeReplay(tunnel_t *t, line_t *line)
{
    if (tunnelNotified(t, line, true, kNotifyTurn))
        twfRecord(&events, '1');
    if (tunnelNotified(t, line, true, kNotifyDelivery))
        twfRecord(&events, t == path[kC] ? '2' : '3');
    if (tunnelNotified(t, line, true, kNotifyWritable))
        twfRecord(&events, '4');
}

static void observeSerial(tunnel_t *t, line_t *line)
{
    twfRecord(&events, tunnelNotified(t, line, true, kNotifyDelivery) ? '!' : '#');
}

static void observeWrite(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    twfRecord(&events, 'w');
}

static void openBeforeFinish(void *userdata)
{
    line_t *line = userdata;
    tunnelReleaseUpstreamInput(path[kC], line);
    closeHere(path[kA], line);
    twfRequire(! events.len || events.seq[0] == 'B', "unblock entered the receiver inside its root");
}

static void finishWithReadyReceiver(tunnel_t *t, line_t *line)
{
    // A synchronous drain is still inside Finish, even after deferring it.
    if (reblock_in_replay)
        tunnelDeferFinish(t, line);
    twfRequire(! tunnelNeighborPayloadBlocked(t, line, true), "a ready replay blocked final output");
    tunnelNextUpstreamPayload(t, line, payload(line, 'f'));
    finishUp(t, line);
    if (reblock_in_replay)
        tunnelCompleteFinish(t, line);
}

static void finishWithBlockedReceiver(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelNeighborPayloadBlocked(t, line, true), "Finish hid a receiver that still blocks delivery");
    finishUp(t, line);
}

static void caseBlockedReplay(twf_worker_env_t *env)
{
    path[kC]->fnPayloadU = watchReplay;
    path[kC]->fnEstD     = holdOnFeedback;
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        twfSetCase("block before entry, preserve order on unblock, recheck reverse feedback and Finish");
        events       = (twf_trace_t) {0};
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, '!'));
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'c'));
        twfRequire(! tunnelDispatchHasRunnableEntries(line) && tunnelDispatchCanStartBatch(line) &&
                       tunnelReceiverPayloadPending(path[kC], line, true) && tunnelPayloadPending(line, true) &&
                       ! tunnelPayloadPending(line, false) && twfLineRefCount(line) == 3,
                   "parked input polluted the runnable count or lost its shared hold");
        discard wloopProcessEvents(env->loop, 0);
        twfRequire(! events.len && ! wloopDeferPending(&env->worker.dispatch.wake), "blocked input was polled");
        reblock_in_replay = mode == 0 || mode == 2;
        if (mode == 0)
        {
            path[kA]->onProtocolProgress = path[kB]->onProtocolProgress = path[kC]->onProtocolProgress = observeReplay;
            const uint32_t refs = twfLineRefCount(line);
            twfRequire(tunnelNotifyDelivery(path[kC], line, true, false) &&
                           tunnelNotifyDelivery(path[kA], line, true, false) &&
                           tunnelNotifyWritable(path[kB], line, true, false) &&
                           tunnelRequestTurn(path[kA], line, true, false) && twfLineRefCount(line) == refs,
                       "slot notifications did not coalesce or retained separate references");
            tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'x'));
            tunnelReleaseUpstreamInput(path[kC], line);
            twfRequireEqualText(
                events.seq, "1xabcdp23", "Est passed the ready suffix or held an empty input completion");
            twfRequire(! tunnelNotifyPending(path[kA], line, true, kNotifyDelivery) &&
                           ! tunnelNotifyPending(path[kC], line, true, kNotifyDelivery) &&
                           tunnelNotifyPending(path[kB], line, true, kNotifyWritable) &&
                           ! wloopDeferPending(&env->worker.dispatch.wake),
                       "reblocked input spun or completed early");
            tunnelNextUpstreamPayload(path[kB], line, payload(line, 'e'));
            tunnelReleaseUpstreamInput(path[kC], line);
            twfRequire(! tunnelPayloadPending(line, true) &&
                           ! tunnelNotifyPending(path[kA], line, true, kNotifyDelivery) &&
                           ! tunnelNotifyPending(path[kC], line, true, kNotifyDelivery) &&
                           ! strcmp(events.seq, "1xabcdp23e4") &&
                           ! tunnelNotifyPending(path[kB], line, true, kNotifyWritable) && events.len == 11,
                       "new input passed older work or a waiting decision was lost");
            tunnelHoldUpstreamInput(path[kC], line);
            twfRequire(tunnelNeighborPayloadBlocked(path[kB], line, true) &&
                           tunnelNotifyWritable(path[kB], line, true, false) &&
                           tunnelNotifyWritable(path[kB], line, true, false) &&
                           tunnelNotifyPending(path[kB], line, true, kNotifyWritable) &&
                           ! wloopDeferPending(&env->worker.dispatch.wake),
                       "empty hold polled, duplicated or allowed the next handoff");
            twfRequire(tunnelNotifyDelivery(path[kC], line, true, false) &&
                           ! tunnelNotifyPending(path[kC], line, true, kNotifyDelivery) && events.len == 12 &&
                           events.seq[11] == '2',
                       "an empty gate should hold only the writer");
            tunnelReleaseUpstreamInput(path[kC], line);
            twfRequire(! tunnelNeighborPayloadBlocked(path[kB], line, true) &&
                           ! tunnelNotifyPending(path[kB], line, true, kNotifyWritable) && events.len == 13 &&
                           events.seq[12] == '4',
                       "empty unblock lost a waiting writer");
            closeHere(path[kA], line);
        }
        else if (mode < 3)
        {
            path[kB]->fnFinishU = finishWithReadyReceiver;
            wloopInvokeNormalCallback(env->loop, openBeforeFinish, line);
            if (mode == 2)
            {
                twfRequireEqualText(events.seq, "abcBdp", "the late Est lost or overtook an earlier delivery");
                twfRequire(lineIsAlive(line) && tunnelPayloadPending(line, true) && ! lineRunnableEventCount(line),
                           "reblocking dropped final output or kept a parked Finish runnable");
                tunnelReleaseUpstreamInput(path[kC], line);
            }
            twfRequireEqualText(
                events.seq, mode == 1 ? "abcfBCDE" : "abcBdpfCDE", "Finish lost ready output or stalled after unblock");
        }
        else
        {
            path[kB]->fnFinishU = finishWithBlockedReceiver;
            closeHere(path[kA], line);
            twfRequireEqualText(events.seq, "B", "Finish skipped the blocked handshake");
            twfRequire(line->backlog_count == 4 && ! lineRunnableEventCount(line) && lineHasCloseDeadline(line) &&
                           lineCanStartWork(line, path[kC]),
                       "the handshake lost its ordered suffix");
            tunnelReleaseUpstreamInput(path[kC], line);
            twfRequireEqualText(events.seq, "BabcCDE", "a closed source lost its last uploads");
        }
        checkDeath(line);
    }
    path[kB]->fnFinishU  = finishUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnEstD     = tunnelDefaultDownstreamEst;
}

static void caseReblockAcrossYield(twf_worker_env_t *env)
{
    twfSetCase("a receiver blocks again after its oldest payload becomes runnable but before delivery");
    events       = (twf_trace_t) {0};
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelHoldUpstreamInput(path[kC], line);
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'a'));
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'b'));

    // The other line spent the worker's delivery quantum. Feedback can still
    // schedule 'a', but the worker must wait for its fairness wake to deliver it.
    line_t *other = createBackloggedLine(env);
    tunnelReleaseUpstreamInput(path[kC], line);
    twfRequire(lineRunnableEventCount(line) == 2 && tunnelReceiverPayloadPending(path[kC], line, true) && ! events.len,
               "replay skipped the yield or failed to schedule the oldest payload");
    tunnelHoldUpstreamInput(path[kC], line);
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'c'));
    twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && ! tunnelDispatchHasRunnableEntries(line) &&
                   tunnelReceiverPayloadPending(path[kC], line, true) &&
                   ! wloopDeferPending(&env->worker.dispatch.wake),
               "reblocked input remained runnable or lost its waiting queue");
    twfRequireEqualText(events.seq, "e", "the other line's Est did not run alone");
    tunnelReleaseUpstreamInput(path[kC], line);
    twfRequireEqualText(events.seq, "eabc", "reblocking lost the oldest payload's position");
    closeHere(path[kA], line);
    closeHere(path[kA], other);
    checkDeath(line);
    checkDeath(other);
}

static void caseSerialGates(twf_worker_env_t *env)
{
    twfSetCase("two slots on one line unblock independently without releasing the final writer early");
    for (unsigned first = kC; first <= kD; ++first)
    {
        events       = (twf_trace_t) {0};
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelHoldUpstreamInput(path[kC], line);
        tunnelHoldUpstreamInput(path[kD], line);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'a'));
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'b'));
        path[kA]->onProtocolProgress = observeSerial;
        twfRequire(tunnelNotifyDelivery(path[kA], line, true, false), "writer failed to wait");
        twfRequire(tunnelPayloadBatchShouldYield(line, true, 2) && ! tunnelPayloadBatchShouldYield(line, true, 3) &&
                       ! tunnelPayloadBatchShouldYield(line, false, 1),
                   "parked record limit lost its direction");
        twfRequire(tunnelRequestTurn(path[kA], line, true, false),
                   "reader without a backend could not continue independently");
        tunnelReleaseUpstreamInput(path[first], line);
        unsigned last = first == kC ? kD : kC;
        twfRequireEqualText(events.seq, "#", "a missing backend made the reader wait for its own parked input");
        twfRequire(tunnelNotifyPending(path[kA], line, true, kNotifyDelivery) &&
                       tunnelReceiverPayloadPending(path[last], line, true) &&
                       ! tunnelReceiverPayloadPending(path[first], line, true) &&
                       ! wloopDeferPending(&env->worker.dispatch.wake),
                   "first release bypassed a blocked slot");
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'c'));
        tunnelReleaseUpstreamInput(path[last], line);
        twfRequireEqualText(events.seq, "#abc!", "transferring between slots lost an input or its completion");
        twfRequire(! tunnelPayloadPending(line, true), "two receivers charged a single handoff twice");
        closeHere(path[kA], line);
        checkDeath(line);
    }
}

static sbuf_t *queuedAllocation(size_t capacity, size_t length)
{
    sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(capacity, 0));
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 'x', length);
    return buf;
}

static void observeDrained(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(! tunnelReceiverPayloadPending(path[kC], line, true) && ! lineQueuedCost(line, true).charge &&
                   admission.settlements == (unsigned) admission.marker,
               "the drain notification ran before input settlement");
    twfRecord(&events, '!');
}

static void caseInputDrained(twf_worker_env_t *env)
{
    enum
    {
        kEmpty,
        kDeliverEmpty,
        kDropEmpty,
        kDiscardEmpty,
        kRetire,
        kAbort
    };
    path[kC]->fnPayloadU = acceptInput;
    for (unsigned mode = kEmpty; mode <= kAbort; ++mode)
    {
        twfSetCase("one input drain rechecks new arrivals, settles empty datagrams and cancels on retirement");
        events = abort_order = (twf_trace_t) {0};
        admission            = (admission_trace_t) {.reject = mode == kDropEmpty};
        line_t *line         = createLine(path[kA]);
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       &lineGetRoutingContext(line)->dest_ctx, "127.0.0.1", 53, IP_PROTO_UDP),
                   "invalid input drain fixture");
        tunnelNextUpstreamInit(path[kA], line);
        path[kC]->onProtocolProgress = observeDrained;
        tunnelHoldUpstreamInput(path[kC], line);
        wloopEnterOperation();
        for (unsigned i = 0; i < 2; ++i)
            twfRequire(tunnelNotifyDelivery(path[kC], line, true, false), "duplicate registration was not coalesced");
        if (mode != kEmpty)
            twfRequire(checkedInput(path[kB], line, true, queuedAllocation(64, 0)) == kTunnelPayloadQueued,
                       "an empty datagram failed admission");
        twfRequire(! events.len && tunnelNotifyPending(path[kC], line, true, kNotifyDelivery),
                   "the wake nested inside its requesting root");
        wloopLeaveOperation(env->loop);
        if (mode != kEmpty)
        {
            twfRequire(! events.len && tunnelNotifyPending(path[kC], line, true, kNotifyDelivery) &&
                           ! wloopDeferPending(&env->worker.dispatch.wake),
                       "a refilled input released its wake or started polling");
            if (mode == kAbort)
                tunnelFailLine(path[kB], line);
            else if (mode == kRetire)
                closeHere(path[kC], line);
            else if (mode == kDiscardEmpty)
                tunnelDiscardInput(path[kC], line, true);
            else
                tunnelReleaseUpstreamInput(path[kC], line);
            twfRequire(admission.settlements == 1 && admission.commits == (unsigned) (mode <= kDropEmpty) &&
                           admission.delivered == (mode == kDeliverEmpty),
                       "incorrect grant outcome on last datagram");
        }
        twfRequire(! tunnelNotifyPending(path[kC], line, true, kNotifyDelivery),
                   "a released or retired input kept its wait");
        if (mode < kRetire)
        {
            twfRequireEqualText(
                events.seq, mode == kDeliverEmpty ? "x!" : "!", "drained input lost or repeated its notification");
            closeHere(path[kA], line);
        }
        else
            twfRequire(! strchr(events.seq, '!') && ! lineIsAlive(line), "a dead slot ran its input notification");
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void caseSilentReblock(twf_worker_env_t *env)
{
    twfSetCase("a renewed hold rechecks a scheduled writer without any waiting event");
    events       = (twf_trace_t) {0};
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    path[kB]->onProtocolProgress = observeWrite;
    tunnelHoldUpstreamInput(path[kC], line);
    for (unsigned i = 0; i < 2; ++i)
        twfRequire(tunnelNotifyWritable(path[kB], line, true, false), "silent writer lost its subscription");
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(path[kC], line);
    tunnelHoldUpstreamInput(path[kC], line);
    wloopLeaveOperation(env->loop);
    twfRequire(! events.len && tunnelNotifyPending(path[kB], line, true, kNotifyWritable) &&
                   ! wloopDeferPending(&env->worker.dispatch.wake),
               "a writer ran or started polling after the gate closed");
    tunnelReleaseUpstreamInput(path[kC], line);
    twfRequireEqualText(events.seq, "w", "silent writer did not run exactly once");
    closeHere(path[kA], line);
    checkDeath(line);
}

static void overflowAndCloseCompanion(void *userdata)
{
    line_t      *root = userdata;
    const size_t size = kLinePayloadLimit + 1;
    twfRequire(tunnelSubmitPayload(path[kB], other_line, true, queuedAllocation(size, size), NULL, NULL) ==
                   kTunnelPayloadRefused,
               "an oversized upload did not trigger forced cleanup");
    // B requests its companion's cleanup after admission closes, while
    // the abort still waits for the current callback to return.
    tunnelPrevDownstreamEst(path[kC], root);
    checkProtectedState(path[kB], other_line);
    twfRequire(! lineCanStartWork(other_line, path[kB]) && ! tunnelDispatchHasRunnableEntries(other_line),
               "an aborting companion admitted more work");
}

static void caseCleanupAfterOverflow(twf_worker_env_t *env)
{
    twfSetCase("forced cleanup honors a companion's destructor without a queued notification");
    events       = (twf_trace_t) {0};
    line_t *root = createLine(path[kA]);
    other_line   = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], root);
    tunnelNextUpstreamInit(path[kA], other_line);
    tunnelHoldUpstreamInput(path[kC], other_line);
    path[kB]->fnEstD = closeBeforeDrain;
    abort_order      = (twf_trace_t) {0};
    wloopInvokeNormalCallback(env->loop, overflowAndCloseCompanion, root);
    path[kB]->fnEstD = tunnelDefaultDownstreamEst;
    twfRequireEqualText(events.seq, "k", "forced cleanup lost B's destructor or also entered its Finish");
    twfRequireEqualText(abort_order.seq, "BCDEA", "Abort must settle the creator last");
    checkDeath(other_line);
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
}

#include "tunnel_dispatch_budgets.h"

static bool refuseParkedCharge(void *context, size_t charge, bool parked)
{
    discard context;
    return ! parked || ! charge;
}

static void caseBlockedGrant(void)
{
    line_t *source = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], source);
    path[kC]->fnPayloadD = acceptInput;
    for (unsigned cancel = 0; cancel < 2; ++cancel)
    {
        twfSetCase("blocked reverse grant commits only at entry and settles exactly once");
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelHoldDownstreamInput(path[kC], line);
        admission    = (admission_trace_t) {0};
        sbuf_t *body = queuedAllocation((kLinePayloadLimit / 2) - sizeof(sbuf_t) - kSbufAllocationAlignment, 1);
        twfRequire(sbufGetQueueCharge(body) == (kLinePayloadLimit / 2) &&
                       checkedInput(path[kD], line, false, body) == kTunnelPayloadQueued && admission.marker &&
                       ! admission.commits && ! admission.settlements,
                   "blocked grant ran early");
        twfRequire(! tunnelDispatchHasRunnableEntries(line) && tunnelProducerShouldYield(line, false) &&
                       ! tunnelProducerShouldYield(line, true),
                   "one parked byte should yield only downstream at the default high water");
        twfRequire(tunnelLinkedDeliveryPending(source, line, false) &&
                       ! tunnelLinkedDeliveryPending(source, line, true),
                   "linked delivery lost the direction of a parked grant");
        if (! cancel)
            tunnelReleaseDownstreamInput(path[kC], line);
        closeHere(path[kC], line);
        twfRequire(admission.settlements == 1 && admission.delivered == ! cancel && admission.commits == ! cancel,
                   "lost or repeated blocked grant settlement");
        checkDeath(line);
    }

    twfSetCase("a budget refusal while reblocking a ready line preserves its pending Abort");
    admission = (admission_trace_t) {0};
    tunnelHoldDownstreamInput(path[kC], source);
    twfRequire(checkedInput(path[kD], source, false, payload(source, 'x')) == kTunnelPayloadQueued,
               "missing grant before reblock");
    // Model a detached Mux binding with no remaining quota for blocked
    // work. The writer becomes ready, then loses capacity before its turn.
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    const tunnel_budget_observer_t observer = {.update = refuseParkedCharge};
    wloopEnterOperation();
    tunnelReleaseDownstreamInput(path[kC], source);
    twfRequire(lineRunnableEventCount(source) == 1 && lineTryRebindBudget(path[kD], source, false, &budget, SIZE_MAX),
               "failed to transfer the ready writer's grant");
    lineObserveBudget(path[kD], source, false, &observer);
    tunnelHoldDownstreamInput(path[kC], source);
    twfRequire(source->aborting && ! admission.settlements, "reblock failed to request Abort before settlement");
    wloopLeaveOperation(getCurrentWorkerLoop());
    twfRequire(! lineIsAlive(source) && ! admission.commits && admission.settlements == 1 && ! admission.delivered &&
                   ! budget.used.charge && ! budget.used.bytes,
               "parking displaced Abort or leaked the writer's grant");
    checkDeath(source);
    path[kC]->fnPayloadD = payloadDown;
}

static input_result_t receiveBlockedDatagram(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t                  *buf = inputTake(input);
    discard                  t;
    const routing_context_t *flow  = lineGetRoutingContext(line);
    const unsigned           index = events.len < 2 ? 1 : 0;
    twfRequire(flow->src_ctx.domain_constant && strcmp(flow->src_ctx.domain, "a.test") == 0 &&
                   flow->dest_ctx.port == 53 + index && flow->local_listener_port == 100 &&
                   flow->peer_source_port == 200 + index && sbufGetLength(buf) == events.len % 2,
               "a parked datagram changed line, name, ports, empty body or FIFO position");
    twfRecord(&events, (char) ('a' + index * 2 + sbufGetLength(buf)));
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void caseBlockedDatagrams(void)
{
    twfSetCase("two UDP lines retain empty records and replay independently");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = receiveBlockedDatagram;
    line_t *lines[2];
    for (unsigned i = 0; i < 2; ++i)
    {
        line_t            *line = lines[i] = createLine(path[kA]);
        routing_context_t *flow            = lineGetRoutingContext(line);
        twfRequire(
            addresscontextSetIpAddressPortProtocol(&flow->dest_ctx, "127.0.0.1", (uint16_t) (53 + i), IP_PROTO_UDP),
            "invalid UDP fixture");
        addresscontextDomainSetConstMem(&flow->src_ctx, "a.test", 6);
        flow->local_listener_port = 100;
        flow->peer_source_port    = (uint16_t) (200 + i);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelHoldUpstreamInput(path[kC], line);
        for (unsigned j = 0; j < 2; ++j)
        {
            sbuf_t      *buf  = queuedAllocation(64, j);
            const size_t cost = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
            tunnelNextUpstreamPayload(path[kB], line, buf);
            twfRequire(lineQueuedCost(line, true).charge == (j + 1) * cost, "incorrect UDP record charge");
        }
    }
    twfRequire(! events.len, "UDP receiver ran before readiness");
    tunnelReleaseUpstreamInput(path[kC], lines[1]);
    twfRequireEqualText(events.seq, "cd", "replaying one UDP flow disturbed its sibling");
    twfRequire(! lineQueuedCost(lines[1], true).charge && tunnelConsumerPaused(path[kA], lines[0], true),
               "replay retained a charge or released pressure on another line");
    tunnelReleaseUpstreamInput(path[kC], lines[0]);
    twfRequireEqualText(events.seq, "cdab", "missing blocked datagram");
    for (unsigned i = 0; i < 2; ++i)
    {
        twfRequire(! lineQueuedCost(lines[i], true).charge, "UDP replay retained its charge");
        closeHere(path[kA], lines[i]);
        checkDeath(lines[i]);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static line_t *parkBeforeDrain(admission_trace_t *trace)
{
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelHoldUpstreamInput(path[kC], line);
    const tunnel_payload_delivery_t grant = {.context = trace, .commit = commitInput, .settle = settleInput};
    twfRequire(tunnelSubmitPayload(path[kB], line, true, payload(line, 'x'), NULL, &grant) == kTunnelPayloadQueued &&
                   ! tunnelDispatchHasRunnableEntries(line) && tunnelNotifyDelivery(path[kA], line, true, false),
               "missing blocked-only shutdown work");
    return line;
}

static void releaseSiblingGate(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    twfRequire(reason == kLineCleanupAbort, "worker drain attempted graceful cleanup");
    twfRecord(twfTrace(t), 'k');
    if (line == outer_line && lineCanStartWork(other_line, t))
        tunnelReleaseUpstreamInput(t, other_line);
}

static void caseLoopClosedBeforeDispatchQuiesce(void)
{
    twfSetCase("a closed loop settles Abort without granting a normal turn before dispatcher quiescence");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    twf_trace_t trace = {0};
    tunnel_t   *owner = twfCreatePrevTunnel(&trace);
    tunnel_t   *sink  = twfCreateNextTunnel(&trace);
    tunnelBind(owner, sink);
    tunnel_chain_t *chain   = twfChainCreate((tunnel_t *[]) {owner, sink}, 2, false);
    line_t         *waiting = twfObservedLine(owner);
    line_t         *closing = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, waiting);
    tunnelNextUpstreamInit(owner, closing);
    tunnelHoldUpstreamInput(sink, waiting);
    tunnelNextUpstreamPayload(owner, waiting, payload(waiting, 'x'));
    owner->onProtocolProgress = rejectProgress;
    twfRequire(tunnelNotifyWritable(owner, waiting, true, false), "failed to park a writer");

    // On worker 0 a lifecycle hook can run after a closing poll checkpoint
    // and before the worker cancels its dispatcher notifications.
    wloopBeginQuiesce(env.loop);
    wloopEnterOperation();
    twfRequire(! tunnelFinishDelivery(owner, closing, true, settleInput, &admission) &&
                   ! tunnelCanSend(owner, closing, true) && ! tunnelOutputOpen(owner, closing, true) &&
                   ! tunnelDispatchCanStartBatch(closing),
               "the closed loop promised a handoff, batch or Finish observation");
    tunnelReleaseUpstreamInput(sink, waiting);
    tunnelCloseFrom(owner, closing);
    admission = (admission_trace_t) {0};
    twfRequire(checkedInput(owner, waiting, true, payload(waiting, '!')) == kTunnelPayloadRefused &&
                   ! admission.marker && ! admission.commits && admission.settlements == 1 &&
                   ! tunnelDispatchAdmitCallback(waiting, owner) && ! tunnelRequestTurn(owner, waiting, true, false),
               "the closed loop admitted a new submission or wake");
    wloopLeaveOperation(env.loop);
    twfRequire(! lineIsAlive(closing) && closing->aborting && lineRunnableEventCount(waiting) == 1 &&
                   tunnelNotifyPending(owner, waiting, true, kNotifyWritable) &&
                   ! wloopDeferPending(&env.worker.dispatch.wake),
               "the boundary skipped Abort, ran ordinary work or scheduled another turn");
    tunnelDispatchQuiesce(&env.worker);
    tunnelDispatchDrain(&env.worker);
    twfRequire(! lineIsAlive(waiting) && waiting->aborting && ! lineInputCost(waiting, true).charge,
               "dispatcher drain left the queued payload behind");
    twfRequire(closing->failure.cause == kLineFailureShutdown && waiting->failure.cause == kLineFailureShutdown &&
                   env.worker.dispatch.failures[kLineFailureShutdown].rate.total == 2,
               "worker stop lost or misclassified a shutdown cause");
    twfRequireEqualText(trace.seq, "II", "shutdown delivered a Payload or graceful Finish");
    twfReleaseObservedLine(closing);
    twfReleaseObservedLine(waiting);
    twfChainDestroy(chain);
    tunnelDestroy(sink);
    tunnelDestroy(owner);
    twfWorkerEnvTeardown(&env);
}

static void caseEmptyGateDrain(void)
{
    twfSetCase("an empty gate owns a writer wait even without a payload or runnable event");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    twf_trace_t trace   = {0};
    tunnel_t   *owner   = twfCreatePrevTunnel(&trace);
    tunnel_t   *sink    = twfCreateNextTunnel(&trace);
    sink->onLineCleanup = releaseSiblingGate;
    tunnelBind(owner, sink);
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {owner, sink}, 2, false);

    // The first line's cleanup releases a shared writer. Opening its
    // sibling's last empty gate must not let that sibling escape drain.
    outer_line = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, outer_line);
    tunnelHoldUpstreamInput(sink, outer_line);
    line_t *line = other_line = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, line);
    tunnelHoldUpstreamInput(sink, line);
    owner->onProtocolProgress = rejectProgress;
    twfRequire(! tunnelNeighborPayloadBlocked(owner, line, false) && tunnelNeighborPayloadBlocked(owner, line, true) &&
                   ! tunnelPayloadPending(line, true) && ! tunnelDispatchHasRunnableEntries(line) &&
                   tunnelNotifyWritable(owner, line, true, false) &&
                   tunnelNotifyPending(owner, line, true, kNotifyWritable),
               "an empty receiver block failed to hold only its incoming writer");
    // A gate released before shutdown leaves this line to its owner.
    line_t *idle = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, idle);
    tunnelHoldUpstreamInput(sink, idle);
    tunnelReleaseUpstreamInput(sink, idle);
    twfRequire(! twfWorkerRunnableCount(&env) && ! wloopDeferPending(&env.worker.dispatch.wake),
               "an empty gate kept the worker awake");
    tunnel_wake_t timer = {0}, later = {0};
    twfRequire(tunnelTimerArmDeadline(owner, idle, &timer, 1, kTunnelWakeOrdinary, rejectDecision, NULL) &&
                   tunnelDefer(sink, idle, &later, kTunnelWakeDrain, rejectDecision, NULL),
               "idle line failed to register owner wakes");
    wloopBeginQuiesce(env.loop);
    twfRequire(! tunnelTimerReset(&timer, 2) &&
                   tunnelRunCallback(owner, idle, rejectDecision, NULL) == kTunnelCallbackDenied,
               "closed loop admitted a reset or ordinary callback");
    tunnelDispatchQuiesce(&env.worker);
    twfRequire(! tunnelWakePending(&timer) && ! tunnelWakePending(&later) &&
                   ! tunnelDefer(owner, idle, &later, kTunnelWakeOrdinary, rejectDecision, NULL),
               "quiescence missed an idle line outside the dispatcher's progress queues");
    twfRequire(! tunnelNotifyPending(owner, line, true, kNotifyWritable), "quiescence missed the empty gate's writer");
    tunnelFailLine(owner, outer_line);
    twfRequire(lineIsAlive(outer_line) && outer_line->aborting, "pending Abort ran before worker drain");
    tunnelDispatchDrain(&env.worker);
    twfRequire(! lineIsAlive(line) && ! lineIsAlive(outer_line), "a sibling's cleanup hid an empty gate from drain");
    twfRequireEqualText(trace.seq, "IIIkk", "drain missed a gate or sent a graceful Finish");
    twfRequire(lineIsAlive(idle) && ! idle->aborting, "dispatcher drain retired an idle owner's line");
    // Repeated cleanup must not move the worker back to quiescence.
    // A Stop hook must see the line gone before advancing to the next owner entry.
    tunnelDispatchQuiesce(&env.worker);
    wloopEnterOperation();
    tunnelFailLine(owner, idle);
    twfRequire(! lineIsAlive(idle), "owner Stop had to return before cleanup settled");
    wloopLeaveOperation(env.loop);
    twfRequireEqualText(trace.seq, "IIIkkk", "owner Stop did not settle the idle line exactly once");
    twfReleaseObservedLine(idle);
    twfReleaseObservedLine(outer_line);
    twfReleaseObservedLine(line);
    outer_line = other_line = NULL;
    twfChainDestroy(chain);
    tunnelDestroy(sink);
    tunnelDestroy(owner);
    twfWorkerEnvTeardown(&env);
}
