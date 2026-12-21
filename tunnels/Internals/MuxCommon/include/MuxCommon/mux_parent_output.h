#pragma once

#include "MuxCommon/mux_limits.h"

typedef struct mux_parent_output_s
{
    buffer_queue_t         pending;
    tunnel_feedback_wait_t wake;
    wloop_deferred_t       turn;
    tunnel_t              *owner;
    line_t                *carrier;
    line_t                *writer; // Borrowed only while the matching child remains linked.
    uint64_t               throttle_started_us;
    uint64_t               last_throttle_us;
    bool                   transport_paused;
    bool                   sources_throttled;
    bool                   pumping;
    bool                   notifying;
    bool                   notify_pending;
} mux_parent_output_t;

/* A resumed writer can refill the FIFO before another child may run.
 * Keep that release part of the pump until its queued response settles. */
static inline bool muxParentOutputBusy(const mux_parent_output_t *output)
{
    return output->pumping || tunnelFeedbackPending(&output->wake) || wloopDeferPending(&output->turn);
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
    assert(output->writer == NULL);
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(&output->pending)) != NULL)
        bufferpoolReuseBuffer(pool, buf);
    bufferqueueDestroy(&output->pending);
}
