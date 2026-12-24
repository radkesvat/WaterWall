#pragma once

/* waterwall.tunnel_dispatch_unit. The worker and pooled A → B → C → D → E
 * path come from the parent fixture. Watch both admission and actual entry. */
static bool pause_in_replay;

static void parkDuringCall(tunnel_t *t, line_t *line)
{
    tunnelUpstreamPayload(t, line, payload(line, 'a')); // Already runnable when blocked.
    tunnelBlockUpstreamPayload(t, line);
    tunnelUpstreamPayload(t, line, payload(line, 'b'));
}

static void holdOnFeedback(tunnel_t *t, line_t *line)
{
    twfRecord(&events, 'p');
    tunnelBlockUpstreamPayload(t, line);
}

static void watchReplay(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    if (consume(line, buf) == 'a' && pause_in_replay)
    {
        tunnelUpstreamPayload(t, line, payload(line, 'd'));
        tunnelDownstreamPause(t, line);
    }
}

static void recordDecision(void *userdata)
{
    twfRecord(&events, *(char *) userdata);
}

static void openBeforeFinish(void *userdata)
{
    line_t *line = userdata;
    tunnelUnblockUpstreamPayload(path[kC], line);
    closeHere(path[kA], line);
    twfRequire(! events.len || events.seq[0] == 'B', "unblock entered the receiver inside its root");
}

static void finishWithReadyReceiver(tunnel_t *t, line_t *line)
{
    twfRequire(! tunnelNeighborPayloadBlocked(t, line, true), "a ready replay blocked final output");
    tunnelNextUpstreamPayload(t, line, payload(line, 'f'));
    finishUp(t, line);
}

static void finishWithBlockedReceiver(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelNeighborPayloadBlocked(t, line, true), "Finish hid a receiver that still blocks delivery");
    finishUp(t, line);
}

static void caseBlockedReplay(twf_worker_env_t *env)
{
    path[kC]->fnPayloadU = watchReplay;
    path[kC]->fnPauseD   = holdOnFeedback;
    path[kC]->fnResumeU  = parkDuringCall;
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        twfSetCase("block before entry, preserve order on unblock, recheck reverse feedback and Finish");
        events       = (twf_trace_t) {0};
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelNextUpstreamResume(path[kB], line);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'c'));
        twfRequire(! tunnelDispatchHasRunnableEntries(line) && tunnelDispatchCanStartBatch(line) &&
                       tunnelReceiverPayloadPending(path[kC], line, true) && tunnelPayloadPending(line, true) &&
                       ! tunnelPayloadPending(line, false) && twfLineRefCount(line) == 3,
                   "parked input polluted the runnable count or lost its shared hold");
        discard wloopProcessEvents(env->loop, 0);
        twfRequire(! events.len && ! wloopDeferPending(&env->worker.dispatch.wake), "blocked input was polled");
        pause_in_replay = mode == 0 || mode == 2;
        if (mode == 0)
        {
            tunnel_feedback_wait_t whole = {0}, local = {0}, quiet = {0}, writer = {0};
            char              one = '1', two = '2', three = '3', four = '4';
            twfRequire(tunnelAfterPayload(line, true, &whole, recordDecision, &three) &&
                           tunnelAfterReceiverPayload(path[kC], line, true, &local, recordDecision, &two) &&
                           tunnelAfterNeighborGateClears(path[kB], line, true, &writer, recordDecision, &four) &&
                           tunnelAfterFeedback(line, &quiet, recordDecision, &one),
                       "failed to wait for delivery");
            tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'x'));
            tunnelUnblockUpstreamPayload(path[kC], line);
            twfRequireEqualText(events.seq, "1xap", "feedback was blocked, polled or passed by the suffix");
            twfRequire(tunnelFeedbackPending(&whole) && tunnelFeedbackPending(&local) &&
                           ! wloopDeferPending(&env->worker.dispatch.wake),
                       "reblocked input spun or completed early");
            tunnelNextUpstreamPayload(path[kB], line, payload(line, 'e'));
            tunnelUnblockUpstreamPayload(path[kC], line);
            twfRequire(! tunnelPayloadPending(line, true) && ! tunnelFeedbackPending(&whole) &&
                           ! tunnelFeedbackPending(&local) && ! strncmp(events.seq, "1xapbcde", 8) &&
                           ! tunnelFeedbackPending(&writer) && events.len == 11,
                       "new input passed older work or a waiting decision was lost");
            tunnelBlockUpstreamPayload(path[kC], line);
            twfRequire(tunnelNeighborPayloadBlocked(path[kB], line, true) &&
                           tunnelAfterNeighborGateClears(path[kB], line, true, &writer, recordDecision, &four) &&
                           tunnelFeedbackPending(&writer) && ! wloopDeferPending(&env->worker.dispatch.wake),
                       "empty block polled or allowed the next handoff");
            /* B's neighbor and the receiver are both C. Only the wait kind differs. */
            twfRequire(! tunnelAfterReceiverPayload(path[kC], line, true, &writer, recordDecision, &four) &&
                           tunnelAfterNeighborGateClears(path[kB], line, true, &writer, recordDecision, &four),
                       "gate wait accepted a different request or rejected its duplicate");
            twfRequire(tunnelAfterReceiverPayload(path[kC], line, true, &local, recordDecision, &two) &&
                           ! tunnelFeedbackPending(&local) && tunnelFeedbackPending(&writer) && events.len == 12 &&
                           events.seq[11] == two,
                       "an empty gate should hold only the writer");
            tunnelUnblockUpstreamPayload(path[kC], line);
            twfRequire(! tunnelNeighborPayloadBlocked(path[kB], line, true) && ! tunnelFeedbackPending(&writer) &&
                           events.len == 13 && events.seq[12] == four,
                       "empty unblock lost a waiting writer");
            closeHere(path[kA], line);
        }
        else if (mode < 3)
        {
            path[kB]->fnFinishU = finishWithReadyReceiver;
            wloopInvokeNormalCallback(env->loop, openBeforeFinish, line);
            twfRequireEqualText(
                events.seq, mode == 1 ? "BabcfCDE" : "BapCDE", "Finish lost ready output or waited for Resume");
        }
        else
        {
            path[kB]->fnFinishU = finishWithBlockedReceiver;
            closeHere(path[kA], line);
            twfRequireEqualText(events.seq, "BCDE", "a closed source waited for a future handshake");
        }
        checkDeath(line);
    }
    path[kB]->fnFinishU  = finishUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPauseD   = tunnelDefaultDownstreamPause;
    path[kC]->fnResumeU  = tunnelDefaultUpstreamResume;
}

static void caseReblockAcrossYield(twf_worker_env_t *env)
{
    twfSetCase("a receiver blocks again after its oldest payload becomes runnable but before delivery");
    events       = (twf_trace_t) {0};
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelBlockUpstreamPayload(path[kC], line);
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'a'));
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'b'));

    // The other line spent the worker's delivery quantum. Feedback can still
    // schedule 'a', but the worker must wait for its fairness wake to deliver it.
    line_t *other = createBackloggedLine(env);
    tunnelUnblockUpstreamPayload(path[kC], line);
    twfRequire(lineRunnableEventCount(line) == 1 && tunnelReceiverPayloadPending(path[kC], line, true) && ! events.len,
               "replay skipped the yield or failed to schedule the oldest payload");
    tunnelBlockUpstreamPayload(path[kC], line);
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'c'));
    twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && ! tunnelDispatchHasRunnableEntries(line) &&
                   tunnelReceiverPayloadPending(path[kC], line, true) &&
                   ! wloopDeferPending(&env->worker.dispatch.wake),
               "reblocked input remained runnable or lost its waiting queue");
    twfRequireEqualText(events.seq, "r", "the other line's Resume did not run alone");
    tunnelUnblockUpstreamPayload(path[kC], line);
    twfRequireEqualText(events.seq, "rabc", "reblocking lost the oldest payload's position");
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
        tunnelBlockUpstreamPayload(path[kC], line);
        tunnelBlockUpstreamPayload(path[kD], line);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'a'));
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'b'));
        tunnel_feedback_wait_t settled = {0}, source = {0};
        char              done = '!', quiet = '#';
        twfRequire(tunnelAfterPayload(line, true, &settled, recordDecision, &done), "writer failed to wait");
        twfRequire(! tunnelPayloadBatchShouldYield(line, true, 1), "small parked bodies counted as runnable events");
        twfRequire(! tunnelLinkedDeliveryPending(line, NULL, true), "source-only wait counted its own parked input");
        twfRequire(tunnelAfterLinkedPayload(line, NULL, true, &source, recordDecision, &quiet),
                   "reader without a backend could not wait for source feedback");
        tunnelUnblockUpstreamPayload(path[first], line);
        unsigned last = first == kC ? kD : kC;
        twfRequireEqualText(events.seq, "#", "a missing backend made the reader wait for its own parked input");
        twfRequire(tunnelFeedbackPending(&settled) && tunnelReceiverPayloadPending(path[last], line, true) &&
                       ! tunnelReceiverPayloadPending(path[first], line, true) &&
                       ! wloopDeferPending(&env->worker.dispatch.wake),
                   "first release bypassed a blocked slot");
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'c'));
        tunnelUnblockUpstreamPayload(path[last], line);
        twfRequireEqualText(events.seq, "#abc!", "transferring between slots lost an input or its completion");
        twfRequire(! tunnelPayloadPending(line, true), "two receivers charged a single handoff twice");
        closeHere(path[kA], line);
        checkDeath(line);
    }
}

static void casePacedReceiver(void)
{
    enum
    {
        kOwnTurn,       // C only waits for its next turn.
        kRefused,       // C waits for output which D refuses to take.
        kRefusedLate,   // D first paces itself, then refuses.
        kResumedInTime, // D takes the output again before the close.
        kPacedModes
    };
    static const char *const names[]    = {"Finish waits for the input of a receiver that paces itself",
                                           "Finish passes a paced receiver whose own output is refused",
                                           "a late refusal releases a Finish that already waits",
                                           "a paced receiver keeps Finish again once its output was taken"};
    static const char *const waiting[]  = {"B", "BCDE", "B", "x!B"};
    static const char *const released[] = {"BaCDE", "BCDE", "BCDE", "x!BaCDE"};
    for (unsigned mode = kOwnTurn; mode < kPacedModes; ++mode)
    {
        twfSetCase(names[mode]);
        events         = (twf_trace_t) {0};
        line_t *line   = createLine(path[kA]);
        line_t *output = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelNextUpstreamInit(path[kA], output);
        tunnel_feedback_wait_t settled = {0};
        char                   done    = '!';
        if (mode != kOwnTurn)
        {
            if (mode == kRefusedLate)
                tunnelPacePayload(path[kD], output, true, NULL);
            else
                tunnelBlockUpstreamPayload(path[kD], output);
            tunnelNextUpstreamPayload(path[kC], output, payload(output, 'x'));
            twfRequire(tunnelAfterLinkedPayload(line, output, true, &settled, recordDecision, &done),
                       "a paced receiver could not wait for its output");
        }
        tunnelPacePayload(path[kC], line, true, mode == kOwnTurn ? NULL : &settled);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'a'));
        if (mode == kResumedInTime)
            tunnelUnblockUpstreamPayload(path[kD], output);
        closeHere(path[kA], line);
        twfRequireEqualText(events.seq, waiting[mode], "Finish overtook paced input or waited for a refused output");
        if (mode == kRefusedLate)
            tunnelBlockUpstreamPayload(path[kD], output);
        else if (mode != kRefused)
            tunnelUnblockUpstreamPayload(path[kC], line);
        twfRequireEqualText(events.seq, released[mode], "a paced receiver lost input or left its Finish waiting");
        tunnelCancelFeedback(&settled);
        closeHere(path[kA], output);
        checkDeath(line);
        checkDeath(output);
    }
}

/* B paces itself behind the input of a second paced receiver. Only the last
 * line is refused, so the refusal has to reach the Finish through both. */
static void casePacedRoute(void)
{
    enum
    {
        kSource,
        kMiddle,
        kLast,
        kRouteLines
    };
    for (unsigned late = 0; late < 2; ++late)
    {
        twfSetCase(late ? "a late refusal releases a Finish through two paced receivers"
                        : "Finish passes two paced receivers in front of a refusal");
        events = (twf_trace_t) {0};
        line_t                *route[kRouteLines];
        tunnel_feedback_wait_t waits[2] = {0};
        char                   done     = '!';
        for (unsigned i = 0; i < kRouteLines; ++i)
        {
            route[i] = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], route[i]);
        }
        tunnelPacePayload(path[kD], route[kLast], true, NULL);
        if (! late)
            tunnelBlockUpstreamPayload(path[kD], route[kLast]);
        for (unsigned i = kLast; i != kSource; --i)
        {
            tunnelNextUpstreamPayload(path[kC], route[i], payload(route[i], 'x'));
            twfRequire(tunnelAfterLinkedPayload(route[i - 1], route[i], true, &waits[i - 1], recordDecision, &done),
                       "a paced receiver could not wait for its output");
            tunnelPacePayload(i - 1 == kSource ? path[kC] : path[kD], route[i - 1], true, &waits[i - 1]);
        }
        tunnelNextUpstreamPayload(path[kB], route[kSource], payload(route[kSource], 'a'));
        closeHere(path[kA], route[kSource]);
        if (late)
        {
            twfRequireEqualText(events.seq, "B", "Finish overtook input whose output could still move");
            tunnelBlockUpstreamPayload(path[kD], route[kLast]);
        }
        twfRequireEqualText(events.seq, "BCDE", "Finish waited for a Resume behind two paced receivers");
        /* The waits hold references on both of their lines. */
        tunnelCancelFeedback(&waits[0]);
        tunnelCancelFeedback(&waits[1]);
        tunnelUnblockUpstreamPayload(path[kD], route[kMiddle]);
        for (unsigned i = kMiddle; i < kRouteLines; ++i)
            closeHere(path[kA], route[i]);
        for (unsigned i = 0; i < kRouteLines; ++i)
            checkDeath(route[i]);
    }
}

static sbuf_t *queuedAllocation(size_t capacity, size_t length)
{
    sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(capacity, 0));
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 'x', length);
    return buf;
}

static void overflowAndCloseCompanion(void *userdata)
{
    line_t      *root = userdata;
    const size_t size = (2U << 20) + 1;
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
    tunnelBlockUpstreamPayload(path[kC], other_line);
    path[kB]->fnEstD = closeBeforeDrain;
    wloopInvokeNormalCallback(env->loop, overflowAndCloseCompanion, root);
    path[kB]->fnEstD = tunnelDefaultDownstreamEst;
    twfRequireEqualText(events.seq, "kCDEA", "forced cleanup lost B's destructor or also entered its Finish");
    checkDeath(other_line);
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
}

static void caseDirectionalLimits(twf_worker_env_t *env)
{
    const enum ram_profiles_e initial    = GSTATE.ram_profile;
    const enum ram_profiles_e profiles[] = {kRamProfileS1Memory,
                                            kRamProfileS2Memory,
                                            kRamProfileM1Memory,
                                            kRamProfileM2Memory,
                                            kRamProfileL1Memory,
                                            kRamProfileL2Memory};
    for (size_t i = 0; i < ARRAY_SIZE(profiles); ++i)
    {
        twfSetCase("shared directional limits accept equality in every RAM profile and reject a one-byte excess");
        GSTATE.ram_profile = profiles[i];
        events             = (twf_trace_t) {0};
        line_t *line       = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelBlockUpstreamPayload(path[kB], line);
        tunnelBlockUpstreamPayload(path[kC], line);
        tunnelBlockDownstreamPayload(path[kC], line);
        for (unsigned j = 0; j < 2; ++j)
        {
            sbuf_t *body = queuedAllocation(1U << 20, 1U << 20);
            twfRequire(tunnelPayloadBatchShouldYield(line, true, 1) == (j == 1) &&
                           ! tunnelPayloadBatchShouldYield(line, false, 1),
                       "parked input should yield only upstream at 1 MiB while a second body still fits");
            twfRequire(tunnelPayloadFitsQueue(line, true, body) &&
                           tunnelSubmitPayload(path[j], line, true, body, NULL, NULL) == kTunnelPayloadQueued,
                       "a fitting body was refused");
        }
        sbuf_t *empty = queuedAllocation((8U << 20) - sizeof(sbuf_t) - kSbufAllocationAlignment, 0);
        twfRequire(sbufGetQueueCharge(empty) == (8U << 20) && tunnelPayloadFitsQueue(line, false, empty) &&
                       tunnelSubmitPayload(path[kD], line, false, empty, NULL, NULL) == kTunnelPayloadQueued,
                   "the full upstream queue denied an empty reply at the exact charge limit");
        tunnelPrevDownstreamEst(path[kC], line);
        twfRequireEqualText(events.seq, "e", "data capacity blocked control");
        sbuf_t *extra = payload(line, 'x');
        twfRequire(tunnelNeighborPayloadFits(path[kC], line, true, extra) &&
                       ! tunnelNeighborPayloadFits(path[kB], line, true, extra),
                   "full parked input should leave an idle forward hop available");
        twfRequire(! tunnelPayloadFitsQueue(line, true, extra) && ! tunnelPayloadFitsQueue(line, false, extra) &&
                       sbufGetRawPtr(extra)[0] == 'x' && lineCanStartWork(line, path[kC]),
                   "capacity probe consumed data, closed the line or missed pressure");
        admission     = (admission_trace_t) {0};
        const bool up = i % 2 == 0;
        twfRequire(checkedInput(path[up ? kB : kD], line, up, extra) == kTunnelPayloadRefused &&
                       admission.settlements == 1 && ! admission.marker && ! admission.commits &&
                       ! tunnelPayloadPending(line, true) && ! tunnelPayloadPending(line, false),
                   "overflow left retained data or committed a refused grant");
        twfRequireEqualText(events.seq, "eBCDEA", "overflow failed to settle the participants");
        checkDeath(line);
        twfRequire(! wloopDeferPending(&env->worker.dispatch.wake), "spurious wake after overflow");
    }
    GSTATE.ram_profile = initial;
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
        tunnelBlockDownstreamPayload(path[kC], line);
        admission = (admission_trace_t) {0};
        sbuf_t *body = queuedAllocation((4U << 20) - sizeof(sbuf_t) - kSbufAllocationAlignment, 1);
        twfRequire(sbufGetQueueCharge(body) == (4U << 20) &&
                       checkedInput(path[kD], line, false, body) == kTunnelPayloadQueued && admission.marker &&
                       ! admission.commits && ! admission.settlements,
                   "blocked grant ran early");
        twfRequire(! tunnelDispatchHasRunnableEntries(line) && tunnelPayloadBatchShouldYield(line, false, 1) &&
                       ! tunnelPayloadBatchShouldYield(line, true, 1),
                   "one parked byte should yield only downstream at 4 MiB of charge");
        twfRequire(tunnelLinkedDeliveryPending(source, line, false) &&
                       ! tunnelLinkedDeliveryPending(source, line, true),
                   "linked delivery lost the direction of a parked grant");
        if (! cancel)
            tunnelUnblockDownstreamPayload(path[kC], line);
        closeHere(path[kC], line);
        twfRequire(admission.settlements == 1 && admission.delivered == ! cancel && admission.commits == ! cancel,
                   "lost or repeated blocked grant settlement");
        checkDeath(line);
    }
    path[kC]->fnPayloadD = payloadDown;
    closeHere(path[kA], source);
    checkDeath(source);
}

static void receiveBlockedDatagram(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard            t;
    routing_context_t *route = lineGetRoutingContext(line);
    twfRequire(route->src_ctx.domain != NULL && ! route->src_ctx.domain_constant &&
                   route->src_ctx.domain[0] == (char) ('a' + events.len) &&
                   route->local_listener_port == 100 + events.len && route->peer_source_port == 200 + events.len &&
                   sbufGetLength(buf) == events.len,
               "a queued datagram lost its name, ports, empty body or FIFO position");
    twfRecord(&events, route->src_ctx.domain[0]);
    lineReuseBuffer(line, buf);
}

static void caseBlockedDatagrams(void)
{
    twfSetCase("empty UDP input owns its route across a blocked wait");
    events                   = (twf_trace_t) {0};
    path[kC]->fnPayloadU     = receiveBlockedDatagram;
    line_t            *line  = createLine(path[kA]);
    routing_context_t *route = lineGetRoutingContext(line);
    twfRequire(addresscontextSetIpAddressPortProtocol(&route->dest_ctx, "127.0.0.1", 53, IP_PROTO_UDP),
               "invalid UDP fixture");
    tunnelNextUpstreamInit(path[kA], line);
    tunnelBlockUpstreamPayload(path[kC], line);
    sbuf_t *full = queuedAllocation((8U << 20) - sizeof(sbuf_t) - kSbufAllocationAlignment, 0);
    twfRequire(! tunnelPayloadFitsQueue(line, true, full), "storage estimate omitted datagram metadata");
    lineReuseBuffer(line, full);
    char name[] = "a.test";
    addresscontextDomainSetConstMem(&route->src_ctx, name, 6);
    for (unsigned i = 0; i < 2; ++i)
    {
        route->local_listener_port = 100 + i;
        route->peer_source_port    = 200 + i;
        tunnelNextUpstreamPayload(path[kB], line, queuedAllocation(64, i));
        ++name[0];
    }
    twfRequire(! events.len, "UDP receiver ran before readiness");
    tunnelUnblockUpstreamPayload(path[kC], line);
    twfRequireEqualText(events.seq, "ab", "missing blocked datagram");
    twfRequire(route->src_ctx.domain == name && name[0] == 'c', "replay changed the live route");
    closeHere(path[kA], line);
    checkDeath(line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static line_t *parkBeforeDrain(tunnel_feedback_wait_t *decision, admission_trace_t *trace)
{
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelBlockUpstreamPayload(path[kC], line);
    const tunnel_payload_delivery_t grant = {.context = trace, .commit = commitInput, .settle = settleInput};
    twfRequire(tunnelSubmitPayload(path[kB], line, true, payload(line, 'x'), NULL, &grant) == kTunnelPayloadQueued &&
                   ! tunnelDispatchHasRunnableEntries(line) &&
                   tunnelAfterPayload(line, true, decision, rejectDecision, NULL),
               "missing blocked-only shutdown work");
    return line;
}

static void caseEmptyGateDrain(void)
{
    twfSetCase("an empty gate owns a writer wait even without a payload or runnable event");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    twf_trace_t trace = {0};
    tunnel_t   *owner = twfCreatePrevTunnel(&trace);
    tunnel_t   *sink  = twfCreateNextTunnel(&trace);
    tunnelBind(owner, sink);
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {owner, sink}, 2, false);
    line_t         *line  = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, line);
    tunnelBlockUpstreamPayload(sink, line);
    tunnel_feedback_wait_t writer = {0};
    twfRequire(! tunnelNeighborPayloadBlocked(owner, line, false) && tunnelNeighborPayloadBlocked(owner, line, true) &&
                   ! tunnelPayloadPending(line, true) && ! tunnelDispatchHasRunnableEntries(line) &&
                   tunnelAfterNeighborGateClears(owner, line, true, &writer, rejectDecision, NULL) &&
                   tunnelFeedbackPending(&writer),
               "an empty receiver block failed to hold only its incoming writer");
    tunnelDispatchQuiesce(&env.worker);
    twfRequire(! tunnelFeedbackPending(&writer), "quiescence missed the empty gate's writer");
    tunnelDispatchDrain(&env.worker);
    twfRequireEqualText(trace.seq, "IFf", "drain missed a line with only an empty gate");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(sink);
    tunnelDestroy(owner);
    twfWorkerEnvTeardown(&env);
}
