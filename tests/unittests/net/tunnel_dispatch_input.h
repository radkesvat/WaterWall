#pragma once

/*
 * Part of waterwall.tunnel_dispatch_unit. The pooled path is A → B → C → D → E.
 * C borrows the line. The test drives its independent wake explicitly.
 * Check both the positions visible to C and the costs paid by the line.
 */
#include "fixtures/payload_gate.h"

typedef struct
{
    bool     up, fail_split, transparent, explicit_send;
    unsigned arrivals, retries, forwards, ends;
    size_t   split;
    sbuf_t  *expected;
} cursor_trace_t;

static cursor_trace_t cursor;

static line_t *inputLine(uint8_t kind)
{
    events = abort_order = (twf_trace_t) {0};
    line_t *line         = createLine(path[kA]);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kind);
    tunnelNextUpstreamInit(path[kA], line);
    return line;
}

static sbuf_t *segment(const char *text)
{
    const size_t n   = strlen(text);
    sbuf_t      *buf = queuedAllocation(64, n);
    if (n)
        memoryCopy(sbufGetMutablePtr(buf), text, n);
    return buf;
}

static void sendSegment(line_t *line, sbuf_t *buf)
{
    if (cursor.up)
        tunnelNextUpstreamPayload(path[kB], line, buf);
    else
        tunnelPrevDownstreamPayload(path[kD], line, buf);
}

static input_result_t checkSegment(tunnel_t *t, line_t *line, input_t *input)
{
    twfRequire(t == path[cursor.up ? kD : kB] && ! inputIsRetry(input), "forward missed the actual neighbor");
    sbuf_t *buf = inputTake(input);
    twfRequire(buf == cursor.expected && sbufGetLength(buf) == 2 && ! memcmp(sbufGetRawPtr(buf), "ef", 2),
               "forward changed the segment identity or cursor");
    ++cursor.forwards;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void caseInlineRelay(void)
{
    twfSetCase("default, explicit and transparent relays preserve the allocation with no queue space");
    path[kD]->fnPayloadU = path[kB]->fnPayloadD = checkSegment;
    enum
    {
        kDefault,
        kExplicit,
        kTransparent
    };
    for (unsigned mode = kDefault; mode <= kTransparent; ++mode)
    {
        path[kC]->fnPayloadU = mode == kExplicit ? reflectUp : tunnelDefaultUpstreamPayload;
        path[kC]->fnPayloadD = mode == kExplicit ? reflectDown : tunnelDefaultDownstreamPayload;
        line_t *line         = inputLine(kAddressContextTransportTcp);
        if (mode == kTransparent)
        {
            path[kC]->fnPayloadU = path[kC]->fnPayloadD = checkSegment; // Only B and D may receive it.
            makeTransparent(path[kC], line);
        }
        for (unsigned up = 0; up < 2; ++up)
        {
            twfRequire(lineTryRebindBudget(path[kA], line, up, NULL, 0), "failed to exclude queued delivery");
            cursor = (cursor_trace_t) {.up = up, .expected = segment("ef")};
            sendSegment(line, cursor.expected);
            twfRequire(cursor.forwards == 1 && ! line->aborting && ! lineInputCost(line, up).charge,
                       "relay needed queue space or failed to forward inline");
        }
        closeHere(path[kA], line);
        checkDeath(line);
    }
    path[kC]->fnPayloadU = path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = path[kB]->fnPayloadD = payloadDown;
}

static input_result_t parseSegments(tunnel_t *t, line_t *line, input_t *input)
{
    const bool      up     = cursor.up;
    stream_input_t *stream = inputStream(input);
    twfRequire(stream && input == tunnelInput(t, line, up) && inputHasItem(input), "missing stream view");
    if (! inputIsRetry(input))
    {
        ++cursor.arrivals;
        if (cursor.arrivals == 1)
        {
            twfRequire(streamAvailable(stream) == 3 && ! memcmp(streamPeek(stream, 3), "abc", 3),
                       "first stream segment changed");
            return kInputReady;
        }
        if (cursor.arrivals == 2)
        {
            twfRequire(admission.commits == 1 && ! admission.settlements && ! admission.entries,
                       "a grant did not precede first entry");
            ++admission.entries;
            twfRequire(streamAvailable(stream) == 6 && inputLength(input) == 3, "delivered prefix or boundary missing");
            tunnelHoldInput(t, line, up);
            return kInputBlocked;
        }
        twfRequire(cursor.arrivals == 3 && cursor.retries == 1 && streamAvailable(stream) == 1 &&
                       streamPeek(stream, 1)[0] == 'g',
                   "later work passed the retained cursor");
        inputDrop(input);
        return kInputReady;
    }

    ++cursor.retries;
    twfRequire(admission.delivered && admission.settlements == 1 && admission.commits == 1 &&
                   streamAvailable(stream) == 6 && lineQueuedPayloadCount(line, up) == 1,
               "a retry repeated delivery or exposed parked input");
    for (unsigned peek = 0; peek < 2; ++peek)
    {
        const uint8_t *header = streamPeek(stream, 4);
        twfRequire(header && ! memcmp(header, "abcd", 4), "gather advanced the cursor");
    }
    streamConsume(stream, 2);
    twfRequire(inputLength(input) == 1 && tunnelInputBytes(t, line, up) == 4, "partial consumption lost position");
    sbuf_t *cd = streamTakeBytes(stream, 2);
    twfRequire(cd && sbufGetLength(cd) == 2 && ! memcmp(sbufGetRawPtr(cd), "cd", 2) &&
                   sbufGetHeadroom(cd) >= bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)),
               "split body or onward padding lost");
    lineReuseBuffer(line, cd);
    inputForward(input);
    twfRequire(! inputHasItem(input) && ! streamAvailable(stream), "forward left a visible item");
    return kInputReady;
}

static void caseSharedCursor(twf_worker_env_t *env)
{
    for (unsigned up = 0; up < 2; ++up)
    {
        if (up)
        {
            path[kC]->fnPayloadU = parseSegments;
            path[kD]->fnPayloadU = checkSegment;
        }
        else
        {
            path[kC]->fnPayloadD = parseSegments;
            path[kB]->fnPayloadD = checkSegment;
        }
        for (unsigned explicit_first = 0; explicit_first < 2; ++explicit_first)
        {
            twfSetCase("a partial header remains readable through both orders of callback and explicit release");
            cursor                = (cursor_trace_t) {.up = up};
            admission             = (admission_trace_t) {0};
            line_t      *line     = inputLine(kAddressContextTransportTcp);
            tunnel_t    *owner    = path[kC];
            tunnel_t    *sender   = path[up ? kB : kD];
            sbuf_t      *first    = segment("abc");
            const size_t retained = sbufGetQueueCharge(first) + tunnelInputSegmentSize();
            sendSegment(line, first);
            twfRequire(lineInputCost(line, up).charge == retained && lineInputCost(line, up).bytes == 3 &&
                           ! lineQueuedCost(line, up).charge && ! lineDrainableCost(line, up).charge &&
                           ! tunnelNeighborPayloadBlocked(sender, line, up) && ! tunnelProducerShouldYield(line, up) &&
                           ! tunnelConsumerPaused(sender, line, up),
                       "a partial prefix was free or blocked the next fragment");

            tunnelHoldInput(owner, line, up);
            cursor.expected     = segment("def");
            const size_t queued = sbufGetQueueCharge(cursor.expected) + tunnelQueuedEventSize();
            twfRequire(checkedInput(sender, line, up, cursor.expected) == kTunnelPayloadQueued &&
                           lineInputCost(line, up).charge == retained + queued &&
                           lineDrainableCost(line, up).charge == queued && ! admission.commits,
                       "submission lost a charge or committed before delivery");
            tunnelReleaseInput(owner, line, up);
            twfRequire(tunnelInputHeld(owner, line, up) && tunnelConsumerPaused(sender, line, up) &&
                           lineInputCost(line, up).charge == 2 * retained && ! lineQueuedPayloadCount(line, up),
                       "queue-to-view transfer mischarged the delivery record or lost a hold");
            sendSegment(line, segment("g"));
            const size_t combined = 2 * retained + queued;
            twfRequire(lineDrainableCost(line, up).charge == combined && lineDrainableCost(line, up).bytes == 7,
                       "drainable backlog missed retained or queued work");
            buffer_budget_t shared;
            bufferbudgetInit(&shared, (buffer_budget_cost_t) {7, combined});
            twfRequire(! lineTryRebindBudget(owner, line, up, &shared, combined - 1) && ! shared.used.charge &&
                           line->default_budget.used.charge == combined &&
                           lineTryRebindBudget(owner, line, up, &shared, combined) && shared.used.charge == combined &&
                           shared.used.bytes == 7 && ! line->default_budget.used.charge &&
                           ! lineTryRebindBudget(owner, line, up, NULL, combined - 1) &&
                           lineTryRebindBudget(owner, line, up, NULL, SIZE_MAX) && ! shared.used.charge,
                       "rebind moved only queued bytes or ignored a retained charge");
            if (explicit_first)
                tunnelReleaseInput(owner, line, up);
            twfRequire(tunnelInputGated(owner, line, up) && cursor.arrivals == 2 && ! cursor.retries,
                       "explicit release cleared automatic pressure");
            wloopEnterOperation();
            tunnelResumeInput(owner, line, up);
            tunnelResumeInput(owner, line, up);
            wloopLeaveOperation(env->loop);
            twfRequire(cursor.retries == 1 && cursor.forwards == 1 && admission.entries == 1 &&
                           admission.settlements == 1,
                       "overlapping wakes repeated a grant or forward");
            if (! explicit_first)
            {
                twfRequire(cursor.arrivals == 2 && tunnelInputHeld(owner, line, up) &&
                               tunnelConsumerPaused(sender, line, up),
                           "Ready cleared the protocol hold");
                tunnelReleaseInput(owner, line, up);
            }
            twfRequire(cursor.arrivals == 3 && ! tunnelConsumerPaused(sender, line, up) &&
                           ! lineInputCost(line, up).charge && ! lineInputCost(line, up).bytes &&
                           ! lineQueuedPayloadCount(line, up) && ! tunnelInputHasItem(owner, line, up),
                       "replay retained pressure, an item or a charge");
            closeHere(path[kA], line);
            checkDeath(line);
        }
        path[kC]->fnPayloadU = path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
        path[kC]->fnPayloadD = path[kB]->fnPayloadD = payloadDown;
    }
}

static input_result_t acceptRecord(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    twfRequire(! inputStream(input), "record handler received a byte view");
    if (inputIsRetry(input))
    {
        twfRequire(! inputHasItem(input) && ! cursor.retries && cursor.arrivals == 1,
                   "empty handoff wake fabricated a second record");
        ++cursor.retries;
        return kInputReady;
    }
    twfRequire(inputHasItem(input), "empty record disappeared");
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == cursor.arrivals && ! inputHasItem(input), "record boundary changed");
    lineReuseBuffer(line, buf);
    return ++cursor.arrivals == 1 ? kInputBlocked : kInputReady;
}

static void caseRecordInput(void)
{
    path[kC]->fnPayloadU = acceptRecord;
    for (unsigned pending = 0; pending < 2; ++pending)
    {
        twfSetCase("admit an empty datagram once and retry only its pending handoff");
        cursor                  = (cursor_trace_t) {.up = true};
        line_t            *line = inputLine(pending ? kAddressContextTransportBoth : kAddressContextTransportUdp);
        twf_payload_gate_t gate = {0};
        twfParkPayload(&gate, path[kC], line, true);
        sendSegment(line, segment(""));
        sendSegment(line, segment("x"));
        twfRequire(! cursor.arrivals && ! tunnelInputHasItem(path[kC], line, true) &&
                       lineQueuedPayloadCount(line, true) == 2,
                   "unadmitted record entered the view");
        twfReleasePayload(&gate);
        twfRequire(cursor.arrivals == 1 && ! tunnelInputHasItem(path[kC], line, true) &&
                       lineQueuedPayloadCount(line, true) == 1 && tunnelConsumerPaused(path[kB], line, true),
                   "blocking repeated a settled record or let another through");
        tunnelResumeInput(path[kC], line, true);
        tunnelResumeInput(path[kC], line, true);
        twfRequire(cursor.arrivals == 2 && cursor.retries == 1 && ! lineInputCost(line, true).charge,
                   "a stale wake replayed an empty record");
        closeHere(path[kA], line);
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t splitSegment(tunnel_t *t, line_t *line, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    twfRequire(stream && streamAvailable(stream) == 3 && ! lineQueuedCost(line, true).charge,
               "partial reader inherited an undelivered record");
    if (! inputIsRetry(input))
    {
        ++cursor.arrivals;
        return kInputBlocked;
    }
    ++cursor.retries;
    const size_t before   = lineInputCost(line, true).charge;
    const bool   reserved = streamReserveTake(stream, 2);
    twfRequire(reserved != cursor.fail_split && streamAvailable(stream) == 3 &&
                   lineInputCost(line, true).charge == before + (reserved ? cursor.split : 0),
               "split reservation moved a byte or charged the wrong geometry");
    if (! reserved)
    {
        twfRequire(line->aborting, "a required split over the ceiling promised a retry");
        return kInputReady;
    }
    streamCancelTake(stream);
    twfRequire(lineInputCost(line, true).charge == before && streamAvailable(stream) == 3,
               "credit cancellation changed the cursor or leaked a reservation");
    sbuf_t *piece = streamTakeBytes(stream, 2);
    twfRequire(piece && sbufGetQueueCharge(piece) == cursor.split && ! memcmp(sbufGetRawPtr(piece), "ab", 2) &&
                   lineInputCost(line, true).bytes == 1 && lineInputCost(line, true).charge == before &&
                   tunnelInputBytes(t, line, true) == 1,
               "prefix consumption freed storage still holding the suffix");
    lineReuseBuffer(line, piece);
    inputDrop(input);
    return kInputReady;
}

static void caseSplitCharge(void)
{
    path[kC]->fnPayloadU = splitSegment;
    for (unsigned fail = 0; fail < 2; ++fail)
    {
        twfSetCase("a split requires simultaneous source and destination storage, including padding");
        cursor       = (cursor_trace_t) {.up = true, .fail_split = fail};
        line_t *line = inputLine(kAddressContextTransportTcp);
        sendSegment(line, segment("abc"));
        const buffer_budget_cost_t retained = lineInputCost(line, true);
        size_t                     capacity;
        twfRequire(sbufTryComputeCapacity(2, bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)), &capacity) &&
                       sbufTryComputeQueueCharge(capacity, &cursor.split),
                   "invalid split geometry");
        const size_t limit = retained.charge + cursor.split - fail;
        twfRequire(lineTryRebindBudget(path[kC], line, true, NULL, limit), "could not set split ceiling");
        tunnelResumeInput(path[kC], line, true);
        twfRequire(line->aborting == (bool) fail && ! lineInputCost(line, true).charge && cursor.retries == 1 &&
                       cursor.arrivals == 1,
                   "split failed at equality or leaked on Abort");
        if (! fail)
            closeHere(path[kA], line);
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t waitWithEmpty(tunnel_t *t, line_t *line, input_t *input)
{
    twfRequire(inputHasItem(input) && ! inputLength(input) && ! inputIsRetry(input),
               "an empty delivery was lost or replayed");
    twfRequire(admission.marker && admission.commits == 1 && ! admission.settlements,
               "the empty delivery entered before its grant or after settlement");
    ++admission.entries;
    ++cursor.arrivals;
    if (cursor.transparent)
        tunnelMakeTransparent(t, line);
    else
        tunnelYieldInput(t, line, true);
    return kInputBlocked;
}

static void finishEmpty(tunnel_t *t, line_t *line)
{
    input_t *left = tunnelInput(t, line, true);
    twfRequire(inputHasItem(left) && inputStream(left) && ! streamAvailable(inputStream(left)) &&
                   tunnelInputHeld(t, line, true),
               "Finish lost an empty item or cleared the writer's hold");
    inputDrop(left);
    ++cursor.ends;
    finishUp(t, line);
}

static void caseEmptyFinish(twf_worker_env_t *env)
{
    path[kC]->fnPayloadU = waitWithEmpty;
    path[kC]->fnFinishU  = finishEmpty;
    for (unsigned transparent = 0; transparent < 2; ++transparent)
    {
        twfSetCase("empty delivered input survives until Finish and prevents premature transparency");
        cursor       = (cursor_trace_t) {.up = true, .transparent = transparent};
        line_t *line = inputLine(kAddressContextTransportTcp);
        admission    = (admission_trace_t) {0};
        wloopEnterOperation();
        twfRequire(checkedInput(path[kB], line, true, segment("")) == kTunnelPayloadInline && admission.delivered &&
                       admission.settlements == 1,
                   "an entered callback that blocked did not settle as delivered");
        if (! transparent)
        {
            twfRequire(tunnelInputHasItem(path[kC], line, true) && ! tunnelInputBytes(path[kC], line, true) &&
                           lineInputCost(line, true).charge && ! lineInputCost(line, true).bytes,
                       "empty item disappeared before EOF");
            closeHere(path[kA], line);
        }
        wloopLeaveOperation(env->loop);
        twfRequire(cursor.arrivals == 1 && cursor.ends == ! transparent && line->aborting == (bool) transparent &&
                       ! lineInputCost(line, true).charge && admission.commits == 1 && admission.settlements == 1 &&
                       admission.delivered,
                   "EOF or abort changed a completed delivery, repeated its grant or left input behind");
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnFinishU  = finishUp;
}

static input_result_t collectPrefix(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    discard line;
    twfRequire(inputStream(input) && inputHasItem(input), "missing partial stream");
    return kInputReady;
}

static void retryProducer(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelProduce(t, line, cursor.up) == kTunnelFlowProceed, "premature producer wake");
    ++cursor.retries;
}

static input_result_t consumeDrainedItem(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    inputDrop(input);
    ++cursor.forwards;
    const size_t remaining = cursor.forwards == 1 ? 300U << 10 : 0;
    twfRequire(lineDrainableCost(line, cursor.up).bytes == remaining, "nested receiver lost the writer's suffix");
    return kInputReady;
}

static void drainOneItem(void *context)
{
    line_t  *line  = context;
    input_t *input = tunnelInput(path[kC], line, cursor.up);
    twfRequire(tunnelWrite(path[kC], line, cursor.up) == kTunnelFlowProceed, "writer could not drain");
    inputForward(input);
}

static input_result_t keepSecondItem(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    if (++cursor.arrivals == 1)
        inputForward(input);
    else
        twfRequire(lineDrainableCost(line, cursor.up).bytes == inputLength(input),
                   "queued arrival disappeared while moving to the cursor");
    return kInputReady;
}

static void caseNestedWatermarks(void)
{
    path[kD]->fnPayloadU = path[kB]->fnPayloadD = consumeDrainedItem;
    path[kB]->onRetryUpstream = path[kD]->onRetryDownstream = retryProducer;
    for (unsigned up = 0; up < 2; ++up)
    {
        for (unsigned queued = 0; queued < 2; ++queued)
        {
            twfSetCase(queued ? "a queued arrival remains charged at a drainable receiver"
                              : "a nested receiver cannot release a producer above low water");
            path[kC]->fnPayloadU = path[kC]->fnPayloadD = queued ? keepSecondItem : collectPrefix;
            cursor                                      = (cursor_trace_t) {.up = up};
            line_t *line                                = inputLine(kAddressContextTransportTcp);
            twfRequire(lineTryRebindBudget(path[kC], line, up, NULL, 1U << 20), "could not set producer limits");
            twf_payload_gate_t gate = {0};
            if (queued)
                twfParkPayload(&gate, path[kC], line, up);
            for (unsigned i = 0; i < 2; ++i)
                sendSegment(line, queuedAllocation(300U << 10, 300U << 10));
            tunnelSetInputDrainable(path[kC], line, up, true);
            twfRequire(tunnelProduce(path[up ? kB : kD], line, up) == kTunnelFlowWaiting, "missed high water");
            if (queued)
            {
                twfReleasePayload(&gate);
                twfRequire(cursor.arrivals == 2 && cursor.forwards == 1 && ! cursor.retries,
                           "transfer into the cursor released the producer above low water");
            }
            for (unsigned i = queued; i < 2; ++i)
            {
                tunnel_drain_t turn = {0};
                twfRequire(tunnelRetainDrain(path[kC], line, &turn) && tunnelRunDrain(&turn, drainOneItem, line),
                           "writer turn refused");
                twfRequire(cursor.forwards == i + 1 && cursor.retries == i, "producer did not wait for low water");
            }
            closeHere(path[kA], line);
            checkDeath(line);
        }
    }
    path[kB]->onRetryUpstream = path[kD]->onRetryDownstream = NULL;
    path[kC]->fnPayloadU = path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = path[kB]->fnPayloadD = payloadDown;
}

typedef struct
{
    line_t *line;
    bool    up, committed;
} copied_grant_t;

static delivery_result_t commitCopy(void *context)
{
    copied_grant_t *copy = context;
    twfRequire(copy->line && ! copy->committed, "grant was reused or committed twice");
    copy->committed = true;
    return commitInput(&admission);
}

static void settleCopy(void *context, bool delivered)
{
    const copied_grant_t *copy = context;
    twfRequire(copy->line && copy->committed == delivered, "settlement did not see its own grant");
    twfRequire(lineInputCost(copy->line, copy->up).charge == (admission.marker ? sizeof(*copy) : 0),
               "delivery storage must stay charged until settlement");
    settleInput(&admission, delivered);
}

static void cancelReadyGrant(void *context)
{
    twf_payload_gate_t *gate = context;
    line_t             *line = gate->line;
    twfReleasePayload(gate);
    closeHere(path[kC], line);
}

static void caseCopiedGrant(void)
{
    twfSetCase("a queued grant survives its caller and moves with the direction budget");
    path[kC]->fnPayloadU = path[kC]->fnPayloadD = acceptInput;
    enum
    {
        kDeliver,
        kCancel,
        kLocalCancel,
        kShort,
        kOverflow
    };
    for (unsigned up = 0; up < 2; ++up)
    {
        for (unsigned mode = kDeliver; mode <= kOverflow; ++mode)
        {
            line_t            *line = inputLine(kAddressContextTransportTcp);
            twf_payload_gate_t gate = {0};
            twfParkPayload(&gate, path[kC], line, up);
            admission                             = (admission_trace_t) {0};
            copied_grant_t                  value = {.line = line, .up = up};
            const tunnel_payload_delivery_t grant = {.context      = &value,
                                                     .commit       = commitCopy,
                                                     .settle       = settleCopy,
                                                     .context_size = mode == kOverflow ? SIZE_MAX : sizeof(value)};
            sbuf_t                         *buf   = segment("x");
            const size_t                    cost  = sbufGetQueueCharge(buf) + tunnelQueuedEventSize() + sizeof(value);
            twfRequire(lineTryRebindBudget(path[kC], line, up, NULL, cost - (mode == kShort)), "grant ceiling");
            const tunnel_payload_result_t result =
                tunnelSubmitPayload(path[up ? kB : kD], line, up, buf, &admission.marker, &grant);
            value.line = NULL;
            if (mode == kShort || mode == kOverflow)
            {
                twfRequire(result == kTunnelPayloadRefused && ! admission.marker && line->aborting,
                           "grant exceeding the ceiling was admitted");
            }
            else
            {
                buffer_budget_t shared;
                bufferbudgetInit(&shared, (buffer_budget_cost_t) {1, cost});
                twfRequire(result == kTunnelPayloadQueued && lineQueuedCost(line, up).charge == cost &&
                               ! lineTryRebindBudget(path[kC], line, up, &shared, cost - 1) &&
                               lineTryRebindBudget(path[kC], line, up, &shared, cost) && shared.used.charge == cost,
                           "the queued grant did not follow its buffer");
                if (mode == kCancel)
                    tunnelFailLine(path[kC], line);
                else if (mode == kLocalCancel)
                {
                    twfRequire(tunnelRunRoot(path[kC], line, cancelReadyGrant, &gate), "independent close refused");
                    twfRequire(! line->dispatch_queue, "last copied grant left a retired line parked");
                }
                else
                {
                    twfReleasePayload(&gate);
                    closeHere(path[kA], line);
                }
                twfRequire(! shared.used.charge && ! shared.used.bytes, "grant leaked after rebind");
            }
            twfRequire(admission.settlements == 1 && admission.delivered == (mode == kDeliver) &&
                           ! lineInputCost(line, up).charge,
                       "incorrect grant settlement");
            checkDeath(line);
        }
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static input_result_t discardObsolete(tunnel_t *t, line_t *line, input_t *input)
{
    ++cursor.arrivals;
    tunnelDiscardInput(t, line, true);
    twfRequire(inputHasItem(input) && inputLength(input) == 3, "cancellation invalidated a borrowed input");
    return kInputReady;
}

static void caseDiscardBorrowedInput(void)
{
    twfSetCase("cancel an obsolete reply during inline entry without a retention allocation");
    path[kC]->fnPayloadU = discardObsolete;
    cursor               = (cursor_trace_t) {.up = true};
    line_t *line         = inputLine(kAddressContextTransportTcp);
    twfRequire(lineTryRebindBudget(path[kC], line, true, NULL, 0), "failed to bind a full data budget");
    cursor.expected = segment("abc");
    sendSegment(line, cursor.expected);
    twfRequire(! line->aborting && cursor.arrivals == 1 && ! lineInputCost(line, true).charge &&
                   ! tunnelInputHasItem(path[kC], line, true),
               "canceled input needed storage or remained visible after return");
    twfRequireLastRecycle(cursor.expected, lineGetBufferPool(line), "obsolete reply was not recycled");
    closeHere(path[kA], line);
    checkDeath(line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t keepInput(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    discard line;
    ++cursor.arrivals;
    return cursor.retries++ && inputHasItem(input) ? kInputBlocked : kInputReady;
}

static delivery_result_t acceptOld(void *context)
{
    discard context;
    twfRequire(false, "discarded input reached its commit");
    return kDeliveryAccept;
}

static void replaceDiscarded(void *context, bool delivered)
{
    line_t *line = context;
    twfRequire(! delivered, "discarded input was delivered");
    // The path is idle again. The replacement belongs to new work.
    tunnelNextUpstreamPayload(path[kB], line, segment("new"));
}

/* Cancellation settles the old grant while the slot can already take new
 * input. The result of that delivery decides the gate, not the discard. */
static void caseSettlementReplacesInput(void)
{
    twfSetCase("a settlement during discard submits the replacement input");
    path[kC]->fnPayloadU = keepInput;
    cursor               = (cursor_trace_t) {.up = true};
    line_t *line         = inputLine(kAddressContextTransportTcp);
    tunnelHoldUpstreamInput(path[kC], line);
    const tunnel_payload_delivery_t grant = {.context = line, .commit = acceptOld, .settle = replaceDiscarded};
    twfRequire(tunnelSubmitPayload(path[kB], line, true, segment("old"), NULL, &grant) == kTunnelPayloadQueued,
               "input passed its gate");
    cursor.retries = 1;
    wloopEnterOperation();
    tunnelDiscardInput(path[kC], line, true);
    tunnelReleaseUpstreamInput(path[kC], line);
    wloopLeaveOperation(getCurrentWorkerLoop());
    twfRequire(cursor.arrivals == 1 && tunnelInputAwaitingResume(path[kC], line, true) &&
                   tunnelInputBytes(path[kC], line, true) == 3,
               "the discard reopened the gate of input that arrived after it");
    const line_direction_t *up = &line->directions[true];
    twfRequire(up->drainable.bytes == 3 && up->drainable.charge == up->data.charge, "retained input lost its share");
    tunnelDiscardInput(path[kC], line, true);
    twfRequire(! up->data.charge && ! up->drainable.charge && ! up->drainable.bytes,
               "a replaced input stayed on the drainable account");
    closeHere(path[kA], line);
    checkDeath(line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t waitForWriter(tunnel_t *t, line_t *line, input_t *input)
{
    if (inputIsRetry(input))
        ++cursor.retries;
    else
        ++cursor.arrivals;
    twfRequire(inputHasItem(input) && inputLength(input) == 2, "a wake changed the retained item");
    const tunnel_progress_t progress = tunnelWriteUpstream(t, line);
    twfRequire(progress != kTunnelFlowStopped, "writer lost its live consumer");
    if (progress == kTunnelFlowWaiting)
        return kInputBlocked;
    inputForward(input);
    return kInputReady;
}

static void resumeWriter(tunnel_t *t, line_t *line)
{
    tunnelResumeInput(t, line, true);
}

static void caseConcurrentWakes(twf_worker_env_t *env)
{
    path[kC]->fnPayloadU      = waitForWriter;
    path[kC]->onRetryUpstream = resumeWriter;
    path[kD]->fnPayloadU      = checkSegment;
    for (unsigned cancel = 0; cancel < 2; ++cancel)
    {
        twfSetCase(cancel ? "discard withdraws a pending wake and cancels the undelivered grant"
                          : "a timer coinciding with a writable handoff resumes the cursor once");
        line_t *line = inputLine(kAddressContextTransportTcp);
        cursor       = (cursor_trace_t) {.up = true, .expected = segment("ef")};
        tunnelHoldUpstreamInput(path[kD], line);
        sendSegment(line, cursor.expected);
        twfRequire(tunnelInputAwaitingResume(path[kC], line, true) && tunnelRetryPending(path[kC], line, true),
                   "blocked writer did not arrange an independent wake");
        wloopEnterOperation();
        tunnelResumeInput(path[kC], line, true); // Timer fires in the same batch as the writer release.
        if (cancel)
        {
            admission = (admission_trace_t) {0};
            twfRequire(checkedInput(path[kB], line, true, segment("x")) == kTunnelPayloadQueued,
                       "the next grant passed an unfinished write");
            tunnelCancelUpstreamRetry(path[kC], line);
            tunnelDiscardInput(path[kC], line, true);
            tunnelResumeInput(path[kC], line, true);
        }
        tunnelReleaseUpstreamInput(path[kD], line);
        wloopLeaveOperation(env->loop);
        twfRequire(cursor.arrivals == 1 && cursor.retries == ! cancel && cursor.forwards == ! cancel &&
                       ! tunnelInputHasItem(path[kC], line, true) && ! tunnelInputHeld(path[kC], line, true) &&
                       ! tunnelConsumerPaused(path[kB], line, true) && ! lineInputCost(line, true).charge,
                   "overlapping wakes repeated a retry or left the writer charged or paused");
        if (cancel)
        {
            twfRequire(admission.settlements == 1 && ! admission.delivered && ! admission.commits,
                       "canceled input committed or settled twice");
            tunnelPrevDownstreamPayload(path[kD], line, segment("y"));
            twfRequireEqualText(events.seq, "y", "discard also stopped the other direction");
        }
        closeHere(path[kA], line);
        checkDeath(line);
    }
    path[kC]->onRetryUpstream = NULL;
    path[kC]->fnPayloadU = path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void casePartialDirections(void)
{
    twfSetCase("two incomplete readers consume shared space without suppressing their next fragments");
    path[kC]->fnPayloadU = path[kC]->fnPayloadD = collectPrefix;
    line_t *line                                = inputLine(kAddressContextTransportTcp);
    for (unsigned up = 0; up < 2; ++up)
    {
        cursor              = (cursor_trace_t) {.up = up};
        sbuf_t      *prefix = segment("abc");
        const size_t charge = sbufGetQueueCharge(prefix) + tunnelInputSegmentSize();
        twfRequire(lineTryRebindBudget(path[kC], line, up, NULL, charge), "could not bind a reader at exact fit");
        sendSegment(line, prefix);
        twfRequire(! line->aborting && lineInputCost(line, up).charge == charge &&
                       line->default_budget.used.charge == (1 + up) * charge && ! tunnelProducerShouldYield(line, up),
                   "partial input raised pressure or exceeded its exact ceiling");
        tunnelSetInputDrainable(path[kC], line, up, true);
        twfRequire(tunnelProducerShouldYield(line, up) && lineDrainableCost(line, up).charge == charge,
                   "a delayed writer escaped producer watermarks");
        tunnelSetInputDrainable(path[kC], line, up, false);
        twfRequire(! tunnelProducerShouldYield(line, up) && ! lineDrainableCost(line, up).charge,
                   "a partial header held the producer");
    }
    sendSegment(line, segment("d"));
    twfRequire(line->aborting && ! line->default_budget.used.charge && ! line->default_budget.used.bytes,
               "retention overflow did not settle both directions");
    checkDeath(line);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

/* The first forward closes the downstream receiver. Ownership of the
 * unfinished batch still transfers on the second, now refused, submission. */
static input_result_t retireDuringInput(tunnel_t *t, line_t *line, input_t *input)
{
    inputDrop(input);
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static input_result_t forwardAfterRetirement(tunnel_t *t, line_t *line, input_t *input)
{
    tunnelNextUpstreamPayload(t, line, segment("close"));
    if (cursor.explicit_send)
        tunnelNextUpstreamPayload(t, line, inputTake(input));
    else
        inputForward(input);
    twfRequire(! inputHasItem(input), "refusal restored an item at the sender");
    twfRequireLastRecycle(cursor.expected, lineGetBufferPool(line), "refusal recycled the wrong buffer");
    return kInputReady;
}

static void caseInputRefusal(void)
{
    path[kC]->fnPayloadU = forwardAfterRetirement;
    path[kD]->fnPayloadU = retireDuringInput;
    for (unsigned explicit_send = 0; explicit_send < 2; ++explicit_send)
    {
        twfSetCase("both forms of sending transfer the last item across refusal");
        cursor                = (cursor_trace_t) {.up = true, .explicit_send = explicit_send};
        line_t        *line   = inputLine(kAddressContextTransportTcp);
        const uint32_t before = twfRecycleCount();
        cursor.expected       = segment("tail");
        sendSegment(line, cursor.expected);
        twfRequire(! lineIsAlive(line) && ! line->aborting && twfRecycleCount() == before + 2,
                   "drop or refused submission leaked or repeated a disposition");
        checkDeath(line);
    }
    path[kC]->fnPayloadU = path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void caseBothBudgetsFull(twf_worker_env_t *env)
{
    twfSetCase("Abort needs no queue space even when both input allowances are full");
    line_t      *line           = fillLine();
    const size_t data           = line->backlog_count;
    const size_t controls_count = kLineControlReserve / tunnelQueuedEventSize();
    wloopEnterOperation();
    for (size_t n = 0; n < controls_count; ++n)
        tunnelPrevDownstreamEst(path[kD], line);
    twfRequire(line->backlog_count == data + controls_count && ! line->aborting &&
                   line->default_budget.used.charge == kLinePayloadLimit,
               "a fitting control was rejected at the data limit");
    tunnelFailLine(path[kB], line);
    twfRequire(line->aborting && line->backlog_count == data + controls_count, "Abort needed a spare delivery record");
    wloopLeaveOperation(env->loop);
    twfRequire(! line->backlog_count && ! line->default_budget.used.charge, "Abort left work or storage behind");
    checkDeath(line);
}
