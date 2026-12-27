#pragma once

/* Part of waterwall.tunnel_dispatch_unit. Keep the receiver's observations
 * independent of the submitter's result, including across a real yield. */
#include "tunnel_admission.h"
#include "wloop_internal.h"

typedef struct
{
    bool     marker, reject, close, delivered;
    unsigned commits, entries, settlements;
    size_t   bytes;
    line_t  *last_pending;
} admission_trace_t;

static admission_trace_t admission;

static delivery_result_t commitInput(void *context)
{
    admission_trace_t *trace = context;
    twfRequire(trace->commits++ == 0 && ! trace->entries && ! trace->settlements, "late or repeated commit");
    return trace->reject ? kDeliveryDrop : kDeliveryAccept;
}

static void settleInput(void *context, bool delivered)
{
    admission_trace_t *trace = context;
    twfRequire(trace->settlements++ == 0 && trace->entries == (unsigned) delivered, "incorrect delivery settlement");
    if (trace->last_pending != NULL)
        twfRequire(! lineRunnableEventCount(trace->last_pending) && twfLineRefCount(trace->last_pending) == 3,
                   "last queued payload lost its line reference before settlement");
    trace->delivered = delivered;
}

static void acceptInput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(admission.marker && admission.commits == 1 && admission.settlements == 0,
               "receiver ran before admission or after cancellation");
    ++admission.entries;
    admission.bytes = sbufGetLength(buf);
    if (admission.bytes != 0)
    {
        const uint8_t *data = sbufGetRawPtr(buf);
        twfRequire(data[0] == 'x' && data[admission.bytes - 1] == 'x', "payload changed in the FIFO");
    }
    twfRecord(&events, 'x');
    lineReuseBuffer(l, buf);
    if (admission.close)
        closeHere(t, l);
}

static tunnel_payload_result_t checkedInput(tunnel_t *sender, line_t *l, bool up, sbuf_t *buf)
{
    const tunnel_payload_delivery_t delivery = {.context = &admission, .commit = commitInput, .settle = settleInput};
    return tunnelSubmitPayload(sender, l, up, buf, &admission.marker, &delivery);
}

static void caseCheckedPayload(twf_worker_env_t *env)
{
    path[kC]->fnPayloadU = acceptInput;
    path[kC]->fnPayloadD = acceptInput;
    for (unsigned up = 0; up < 2; ++up)
    {
        twfSetCase("checked inline delivery publishes admission before a closing receiver");
        events    = (twf_trace_t) {0};
        line_t *l = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], l);
        tunnel_t *sender        = path[up ? kB : kD];
        admission               = (admission_trace_t) {.reject = true};
        const unsigned recycled = twfRecycleCount();
        twfRequire(checkedInput(sender, l, up, payload(l, '!')) == kTunnelPayloadRefused && ! admission.marker &&
                       admission.commits == 1 && admission.settlements == 1 && ! admission.entries &&
                       twfRecycleCount() == recycled + 1 && l->lifetime_holds == 0 && twfLineRefCount(l) == 2,
                   "declined inline grant was admitted or leaked a buffer, frame or reference");
        admission = (admission_trace_t) {.close = true};
        twfRequire(checkedInput(sender, l, up, payload(l, 'x')) == kTunnelPayloadInline && admission.delivered &&
                       admission.settlements == 1 && admission.marker && ! lineIsAlive(l),
                   "inline close hid a successful handoff");
        checkDeath(l);
    }

    enum
    {
        kDeliver,
        kCancel,
        kDecline,
        kLargeBody,
        kLargeEmpty
    };
    for (unsigned mode = kDeliver; mode <= kLargeEmpty; ++mode)
    {
        twfSetCase("a pending Init admits only its receiver and the queued grant remains reversible");
        const bool cancel = mode == kCancel, reject = mode == kDecline;
        events    = (twf_trace_t) {0};
        line_t *l = createBackloggedLine(env);
        admission = (admission_trace_t) {.reject = reject, .last_pending = cancel ? NULL : l};
        tunnelNextUpstreamInit(path[kB], l);
        tunnelNextUpstreamInit(path[kB], l); // A duplicate must not occupy a second FIFO position.
        checkFresh(path[kC], l);
        twfRequire(l->pending_init == path[kC], "queued Init did not reserve C");
        unsigned before = twfRecycleCount();
        tunnelUpstreamPayload(path[kD], l, payload(l, '!'));
        twfRequire(lineRunnableEventCount(l) == 2 && twfRecycleCount() == before + 1,
                   "an unrelated fresh target borrowed C's queued Init");
        /* Exercise logical length and retained storage independently. Both
         * a large payload and an empty write in that allocation must queue. */
        const size_t size  = 2U * 1024U * 1024U;
        const size_t bytes = mode == kLargeBody ? size : mode == kLargeEmpty ? 0 : 1;
        sbuf_t      *buf   = bufferpoolGetBestFit(env->pool, mode >= kLargeBody ? size : bytes, 0);
        sbufSetLength(buf, bytes);
        if (bytes != 0)
            memorySet(sbufGetMutablePtr(buf), 'x', bytes);
        const tunnel_payload_result_t result = checkedInput(path[kB], l, true, buf);
        twfRequire(result == kTunnelPayloadQueued && admission.marker && ! admission.commits && ! admission.entries &&
                       ! admission.settlements && l->backlog_count == 3 && lineRunnableEventCount(l) == 2,
                   "queued grant refused, committed early or lost its position");
        if (cancel)
        {
            tunnelFailLine(path[kB], l);
            checkRetired(path[kB], l);
            checkFresh(path[kC], l);
            twfRequire(! lineIsAlive(l), "Abort left the creator alive");
            before = twfRecycleCount();
            tunnelUpstreamPayload(path[kC], l, payload(l, '!'));
            twfRequireEqualU32(twfRecycleCount(), before + 1, "retired predecessor admitted a later payload");
            before = twfRecycleCount();
            twfRequire(tunnelSubmitPayload(path[kB], l, true, payload(l, '!'), &admission.marker, NULL) ==
                               kTunnelPayloadRefused &&
                           admission.marker && twfRecycleCount() == before + 1,
                       "a stale sender submitted again or erased earlier admission");
        }
        discard wloopProcessEvents(env->loop, 0);
        twfRequire(l->pending_init == NULL, "settled Init retained its reservation");
        twfRequire(admission.commits == (unsigned) ! cancel && admission.settlements == 1 &&
                       admission.delivered == (! cancel && ! reject) && admission.marker &&
                       admission.bytes == (admission.delivered ? bytes : 0),
                   "canceled, refused or delivered grant settled incorrectly");
        if (cancel)
        {
            checkFresh(path[kC], l);
            checkRetired(path[kB], l);
            twfRequireEqualU32(twfRecycleCount(), before + 1, "stale input did not settle once");
        }
        else
        {
            twfRequireEqualText(events.seq, reject ? "r" : "rx", "a pending write passed its Init or Resume");
            closeHere(path[kA], l);
        }
        checkDeath(l);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;

    for (unsigned empty = 0; empty < 2; ++empty)
    {
        twfSetCase("a 17 MiB allocation behind Init refuses the grant and retires only that stream");
        line_t *l = createBackloggedLine(env);
        tunnelNextUpstreamInit(path[kB], l);
        const size_t size = 17U << 20;
        sbuf_t      *buf  = bufferpoolGetBestFit(env->pool, size, 0);
        sbufSetLength(buf, empty ? 0 : size);
        admission               = (admission_trace_t) {0};
        const unsigned recycled = twfRecycleCount();
        twfRequire(checkedInput(path[kB], l, true, buf) == kTunnelPayloadRefused && ! admission.marker &&
                       admission.settlements == 1 && ! admission.commits && ! admission.delivered &&
                       twfRecycleCount() == recycled + 1 && ! lineCanStartWork(l, path[kA]),
                   "oversized queued write was admitted, leaked or left a usable stream");
        discard wloopProcessEvents(env->loop, 0);
        checkDeath(l);
    }
}

static unsigned capacity_parks, capacity_cancels;

static tunnel_readiness_t waitForRoom(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    checkProtectedState(t, line);
    twfRequire(! admission.commits && ! admission.settlements && sbufGetLength(buf) == 1,
               "capacity check changed grant or input");
    plan->slots = 1;
    return capacity_parks ? kPayloadImpossible : kPayloadBlocked;
}

static void registerRoom(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    twfRequire(! capacity_parks++ && plan->slots == 1 && tunnelReceiverPayloadPending(t, line, true),
               "capacity wait did not retain the original input");
}

static void cancelRoom(tunnel_t *t, line_t *line)
{
    checkProtectedState(t, line);
    twfRequire(! lineCanStartWork(line, t) && ! capacity_cancels++ && ! admission.commits && ! admission.settlements,
               "writer cancellation missed admission closure or ran after settlement");
}

static void caseCapacityHandoff(twf_worker_env_t *env)
{
    twfSetCase("transparency releases a selected writer even after its capacity wake");
    const tunnel_payload_admission_t rule = {.check = waitForRoom, .park = registerRoom, .cancel = cancelRoom};
    path[kC]->payloadAdmissionU           = &rule;
    path[kD]->fnPayloadU                  = acceptInput;
    for (unsigned fail = 0; fail < 2; ++fail)
    {
        capacity_parks = capacity_cancels = 0;
        events = abort_order = (twf_trace_t) {0};
        admission            = (admission_trace_t) {0};
        line_t *line         = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        twfRequire(checkedInput(path[kB], line, true, payload(line, 'x')) == kTunnelPayloadQueued &&
                       capacity_parks == 1 && ! lineRunnableEventCount(line),
                   "capacity check did not park inline input");
        wloopEnterOperation();
        tunnelBlockUpstreamPayload(path[kC], line);
        tunnelWakePayload(path[kC], line, true);
        makeTransparent(path[kC], line);
        checkTransparent(path[kC], line);
        twfRequire(capacity_cancels == 1 && ! admission.settlements && ! admission.commits,
                   "selected writer turn survived destruction of the protocol slot");
        if (fail)
            tunnelFailLine(path[kB], line);
        wloopLeaveOperation(env->loop);
        twfRequire(capacity_cancels == 1 && admission.settlements == 1 && admission.commits == ! fail &&
                       admission.delivered == ! fail,
                   "transparent replay missed settlement or canceled a released writer");
        if (! fail)
            closeHere(path[kA], line);
        checkDeath(line);
    }

    twfSetCase("a permanent refusal on retry cancels the next grant and another receiver's control");
    capacity_parks = capacity_cancels = 0;
    events = abort_order = (twf_trace_t) {0};
    admission            = (admission_trace_t) {0};
    line_t *line         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    twfRequire(checkedInput(path[kB], line, true, payload(line, 'x')) == kTunnelPayloadQueued && capacity_parks == 1,
               "the writer did not park its first grant");

    admission_trace_t               later = {0};
    const tunnel_payload_delivery_t grant = {.context = &later, .commit = commitInput, .settle = settleInput};
    twfRequire(tunnelSubmitPayload(path[kB], line, true, payload(line, 'y'), NULL, &grant) == kTunnelPayloadQueued &&
                   ! lineRunnableEventCount(line),
               "the second grant passed the parked writer");

    wloopEnterOperation();
    tunnelWakePayload(path[kC], line, true);
    tunnelPrevDownstreamEst(path[kB], line);
    twfRequire(lineRunnableEventCount(line) == 3, "the retry and its suffix did not become runnable together");
    wloopLeaveOperation(env->loop);
    twfRequire(capacity_cancels == 1 && ! admission.commits && ! later.commits && admission.settlements == 1 &&
                   later.settlements == 1 && ! admission.delivered && ! later.delivered,
               "permanent refusal lost a cancellation or committed a grant");
    twfRequireEqualText(abort_order.seq, "BCDEA", "permanent refusal missed cleanup or repeated a participant");
    twfRequire(! events.len && ! twfWorkerRunnableCount(env) && ! wloopDeferPending(&env->worker.dispatch.wake),
               "a delivery or worker wake escaped Abort");
    checkDeath(line);
    path[kD]->fnPayloadU        = tunnelDefaultUpstreamPayload;
    path[kC]->payloadAdmissionU = NULL;
}

static tunnel_payload_delivery_t recyclable_descriptor;

static void rejectChangedDescriptor(void *context, bool delivered)
{
    discard context;
    discard delivered;
    twfRequire(false, "dispatch read the original grant descriptor after commit");
}

static delivery_result_t recycleDescriptor(void *context)
{
    // The descriptor may be reused at commit. Only the independent
    // settlement context has to stay live.
    recyclable_descriptor.settle = rejectChangedDescriptor;
    return commitInput(context);
}

static void caseDescriptorCopy(void)
{
    twfSetCase("inline delivery owns its grant descriptor until settlement");
    path[kC]->fnPayloadU = acceptInput;
    for (unsigned reject = 0; reject < 2; ++reject)
    {
        events       = (twf_trace_t) {0};
        admission    = (admission_trace_t) {.reject = reject};
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        recyclable_descriptor =
            (tunnel_payload_delivery_t) {.context = &admission, .commit = recycleDescriptor, .settle = settleInput};
        twfRequire(
            tunnelSubmitPayload(path[kB], line, true, payload(line, 'x'), &admission.marker, &recyclable_descriptor) ==
                    (reject ? kTunnelPayloadRefused : kTunnelPayloadInline) &&
                admission.commits == 1 && admission.settlements == 1 && admission.delivered == ! reject,
            "a recycled descriptor affected the copied settlement");
        closeHere(path[kA], line);
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void closeOnCancel(void *context, bool delivered)
{
    line_t *line = context;
    twfRequire(! delivered && ! admission.settlements++, "a discarded grant settled twice or as delivered");
    closeHere(path[kA], line);
}

/* The Finish of that close can retire the receiver's slot at once, and with
 * it the queue record whose cancellation is still running. */
static void caseDiscardClosesSource(void)
{
    twfSetCase("a source that closes on its discarded grant retires the discarding receiver once");
    admission    = (admission_trace_t) {0};
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelBlockUpstreamPayload(path[kB], line);
    const tunnel_payload_delivery_t delivery = {.context = line, .commit = commitInput, .settle = closeOnCancel};
    twfRequire(tunnelSubmitPayload(path[kA], line, true, payload(line, 'x'), NULL, &delivery) == kTunnelPayloadQueued,
               "the blocked grant did not wait");
    events = (twf_trace_t) {0};
    markCleanup(path[kB], line);
    tunnelDiscardInput(path[kB], line, true);
    twfRequire(admission.settlements == 1 && ! lineIsAlive(line), "the close did not follow the canceled grant");
    twfRequireEqualText(events.seq, "BCDEk", "the receiver was not cleaned up exactly once after its Finish");
    checkDeath(line);
}
