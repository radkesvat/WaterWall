#pragma once

#include "MuxCommon/mux_line.h"
#include "fixtures/payload_gate.h"
#include "mux_fixture.h"

/* Configure exact synthetic limits on a newly built, still empty parent.
 * The WW ceiling is copied on attach, so also rebind any seeded child. */
static void setReceiveLimits(mux_line_t *parent, mux_limits_t *limits, uint32_t child_limit, uint32_t parent_limit)
{
    buffer_budget_t *budget = &parent->parent_state->receive->budget;
    bufferbudgetAssertEmpty(budget);
    limits->parent_buffer_limit = parent_limit;
    limits->child_buffer_limit  = child_limit;
    bufferbudgetInit(budget, (buffer_budget_cost_t) {SIZE_MAX, parent_limit ? parent_limit : SIZE_MAX});
    for (mux_line_t *child = parent->child_next; child; child = child->child_next)
        twfRequire(lineTryRebindBudget(child->t, child->l, ! muxToCarrierUpstream(parent), budget, child_limit),
                   "could not set the fixture's receive ceiling");
}

/* Several CIDs can independently stall at this test endpoint. A
 * capacity wait tests delivery separately from advisory pressure. */
static line_t *decodedGates[32];

static tunnel_readiness_t checkDecodedGate(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard t;
    discard buf;
    discard plan;
    for (size_t i = 0; i < ARRAY_SIZE(decodedGates); ++i)
        if (decodedGates[i] == line)
            return kPayloadBlocked;
    return kPayloadReady;
}

static void setDecodedGate(tunnel_t *receiver, line_t *line, bool upstream, bool blocked)
{
    static const tunnel_payload_admission_t rule = {.check = checkDecodedGate, .park = twfPayloadGateWait};
    const tunnel_payload_admission_t **slot = upstream ? &receiver->payloadAdmissionU : &receiver->payloadAdmissionD;
    twfRequire(! *slot || *slot == &rule, "decoded gate would replace another admission rule");
    *slot        = &rule;
    size_t empty = ARRAY_SIZE(decodedGates);
    for (size_t i = 0; i < ARRAY_SIZE(decodedGates); ++i)
    {
        if (decodedGates[i] == line)
        {
            if (! blocked)
            {
                decodedGates[i] = NULL;
                tunnelWakePayload(receiver, line, upstream);
            }
            return;
        }
        if (! decodedGates[i])
            empty = i;
    }
    twfRequire(blocked && empty < ARRAY_SIZE(decodedGates), "no matching test gate");
    decodedGates[empty] = line;
}

/* Directly inject a decoded delivery into the normal WW receive direction.
 * The destination supplies the gate. The parser cases use carrier frames. */
static bool queueDecoded(mux_line_t *child, sbuf_t *buf)
{
    tunnel_t *mux      = child->t;
    line_t   *line     = child->l;
    bool      upstream = ! muxToCarrierUpstream(child->parent);
    setDecodedGate(upstream ? mux->next : mux->prev, line, upstream, true);
    buf = muxPrepareQueuedPayload(lineGetBufferPool(line), buf);
    return tunnelSubmitPayload(mux, line, upstream, buf, NULL, NULL) == kTunnelPayloadQueued;
}

static size_t decodedCost(buffer_pool_t *pool, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(pool);
    buf         = sbufReserveSpace(buf, length);
    sbufSetLength(buf, length);
    buf               = muxPrepareQueuedPayload(pool, buf);
    const size_t cost = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
    bufferpoolReuseBuffer(pool, buf);
    return cost;
}

/* A body split from a longer delivery uses WW's exact padded allocation.
 * A whole unread suffix can still transfer the pool allocation above. */
static inline size_t splitCost(buffer_pool_t *pool, uint32_t length)
{
    sbuf_t      *buf  = sbufCreateWithPadding(length, bufferpoolGetLargeBufferPadding(pool));
    const size_t cost = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
    bufferpoolReuseBuffer(pool, buf);
    return cost;
}

static sbuf_t *decodedInput(buffer_pool_t *pool, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(pool);
    buf         = sbufReserveSpace(buf, length);
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), (uint8_t) length, length);
    return buf;
}

/* Two retained 4097-byte allocations cost more than one 20 KiB allocation
 * despite holding fewer logical bytes. Neither historical maximum is a
 * valid victim selector. Keep three empty siblings in the same index. */
static void exerciseSkewedArrival(tunnel_t *mux, line_t *carrier, line_t *older, line_t *arriving, mux_limits_t *limits,
                                  twf_trace_t *trace)
{
    enum
    {
        kEntry   = 4097,
        kTrigger = 20U * 1024U
    };
    buffer_pool_t  *pool    = lineGetBufferPool(older);
    mux_line_t     *parent  = lineGetState(carrier, mux);
    mux_line_t     *large   = lineGetState(older, mux);
    mux_line_t     *trigger = lineGetState(arriving, mux);
    const mux_cid_t cid     = trigger->connection_id;
    const bool      up      = ! muxToCarrierUpstream(parent);
    const size_t    charge  = decodedCost(pool, kEntry);
    const size_t    next    = decodedCost(pool, kTrigger);
    twfRequire(2 * charge > next && 2 * charge + next <= UINT32_MAX && parent->children_count == 5,
               "skewed charge setup is not exercising a smaller arrival");
    setReceiveLimits(parent, limits, limits->child_buffer_limit, (uint32_t) (2 * charge + next - 1));
    trigger->open_frame_submitted = true;
    twfRequire(queueDecoded(large, decodedInput(pool, kEntry)) && queueDecoded(large, decodedInput(pool, kEntry)),
               "could not retain two earlier allocations");
    twfRequire(lineQueuedCost(older, up).bytes == 2 * kEntry && lineQueuedCost(older, up).charge == 2 * charge &&
                   lineQueuedPayloadCount(older, up) == 2 &&
                   muxChildQueueUsage(parent->parent_state).charge == 2 * charge,
               "the older child was not charged for two records");
    uint8_t control[kMuxFrameLength];
    trace->capture          = control;
    trace->capture_capacity = sizeof(control);
    twfRequire(! queueDecoded(trigger, decodedInput(pool, kTrigger)), "one-byte overflow succeeded");
    muxTestSettle();
    mux_frame_t frame;
    twfRequire(trace->capture_len == sizeof(control), "the failed arrival did not emit exactly one control");
    muxDecodeFrameHeader(control, &frame);
    trace->capture = NULL;
    twfRequire(frame.flags == kMuxFlagClose && frame.cid == cid && ! trace->prev_finish && ! trace->next_finish,
               "the wrong CID failed or the failed stream reported Finish");
    twfRequire(! lineIsAlive(arriving) && arriving->aborting && ! muxFindChildByConnectionId(parent, cid) &&
                   lineIsAlive(carrier) && parent->children_count == 4 &&
                   lineQueuedCost(older, up).charge == 2 * charge &&
                   muxChildQueueUsage(parent->parent_state).charge == 2 * charge,
               "arrival overflow displaced a larger sibling or released an unrelated charge");
    setDecodedGate(up ? mux->next : mux->prev, older, up, false);
    twfRequire((up ? trace->next_payload_bytes : trace->prev_payload_bytes) == 2 * kEntry &&
                   ! muxChildQueueUsage(parent->parent_state).charge,
               "the surviving child could not drain both earlier records");
}
