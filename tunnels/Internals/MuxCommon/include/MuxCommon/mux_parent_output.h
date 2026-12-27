#pragma once

#include "MuxCommon/mux_limits.h"

typedef struct mux_parent_output_s
{
    buffer_queue_t         pending;
    tunnel_feedback_wait_t wake;
    wloop_deferred_t       turn;
    tunnel_t              *owner;
    line_t                *carrier;
    uint64_t               throttle_started_us;
    uint64_t               last_throttle_us;
    bool                   transport_paused;
    bool                   sources_throttled;
    bool                   pumping;
} mux_parent_output_t;

/* A single pump owns the FIFO across handoffs and bounded turns. */
static inline bool muxParentOutputBusy(const mux_parent_output_t *output)
{
    return output->pumping || tunnelFeedbackPending(&output->wake) || wloopDeferPending(&output->turn);
}

static inline bool muxOutputPending(tunnel_t *t, line_t *carrier, bool upstream)
{
    return tunnelPayloadPending(carrier, upstream) || tunnelPressurePending(t, carrier, upstream);
}

/* A runnable cross-line write serializes the carrier without applying
 * pressure to its source. Even a brief Pause discards held UDP input. */
static inline bool muxOutputBlocked(const mux_parent_output_t *output, line_t *carrier, bool upstream)
{
    return output->transport_paused || linePayloadParked(carrier, upstream);
}

/* A fresh writer can arrive after Unblock, before the old delivery wake
 * runs. Watch for a new stall even if the same handoff parks again. */
static inline void muxRefreshOutputWait(mux_parent_output_t *output, line_t *carrier, bool upstream)
{
    if (output->wake.kind == kTunnelDecisionDelivery && ! linePayloadParked(carrier, upstream))
        tunnelCancelFeedback(&output->wake);
}

/* A silent gate can close after a runnable handoff was queued. Observe
 * that transition once, then wait for actual delivery before sending again. */
static inline void muxWaitForOutput(tunnel_t *t, line_t *carrier, bool upstream, tunnel_feedback_wait_t *wake,
                                    TunnelFeedbackFn run, void *userdata)
{
    tunnel_decision_kind_t kind = kTunnelDecisionPressure;
    if (tunnelPayloadPending(carrier, upstream))
        kind = linePayloadParked(carrier, upstream) ? kTunnelDecisionDelivery : kTunnelDecisionDeliveryOrParked;
    const bool waiting = tunnelDecide(t, carrier, upstream, kind, false, wake, run, userdata);
    discard    waiting;
}

/* The boolean makes timestamp zero a valid start. Time comes from the owner loop. */
static inline void muxParentOutputSetThrottled(mux_parent_output_t *output, bool throttled, uint64_t now_us)
{
    assert(output->sources_throttled != throttled);
    if (throttled)
        output->throttle_started_us = now_us;
    else
        output->last_throttle_us = now_us - output->throttle_started_us;
    output->sources_throttled = throttled;
}

static inline uint64_t muxParentOutputThrottleMS(const mux_parent_output_t *output, uint64_t now_us)
{
    return output->sources_throttled ? (now_us - output->throttle_started_us) / 1000 : 0;
}

/* Unbound FIFO. Failure leaves ownership with the caller. */
static inline bool muxParentOutputEnqueue(mux_parent_output_t *output, sbuf_t **buf, size_t limit)
{
    assert(output->pending.budget == NULL);
    const size_t used = bufferqueueGetCharge(&output->pending);
    return used <= limit && sbufGetQueueCharge(*buf) <= limit - used && bufferqueueTryPushBack(&output->pending, buf);
}

static inline void muxParentOutputDestroy(mux_parent_output_t *output, buffer_pool_t *pool)
{
    tunnelCancelFeedback(&output->wake);
    if (wloopDeferPending(&output->turn))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &output->turn);
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(&output->pending)) != NULL)
        bufferpoolReuseBuffer(pool, buf);
    bufferqueueDestroy(&output->pending);
}
