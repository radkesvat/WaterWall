#pragma once

/* Part of waterwall.tunnel_dispatch_unit. Keep the receiver's observations
 * independent of the submitter's result, including across a real yield. */
#include "tunnel_admission.h"

typedef struct
{
    bool     marker, reject, close, delivered;
    unsigned commits, entries, settlements;
    size_t   bytes;
    line_t  *last_pending;
} admission_trace_t;

static admission_trace_t admission;

static bool commitInput(void *context)
{
    admission_trace_t *trace = context;
    twfRequire(trace->commits++ == 0 && ! trace->entries && ! trace->settlements, "late or repeated commit");
    return ! trace->reject;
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
                       ! admission.settlements && lineRunnableEventCount(l) == 3,
                   "queued grant refused, committed early or lost its position");
        if (cancel)
        {
            closeHere(path[kB], l);
            checkRetired(path[kB], l);
            checkFresh(path[kC], l);
            twfRequire(lineCanStartWork(l, path[kA]), "retirement lost the surviving creator");
            /* A resolved send has no sender check. C still has a queued Init,
             * but it cannot join the line after B retires. */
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
            twfRequireEqualU32(twfRecycleCount(), before + 2, "canceled input did not settle once");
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
