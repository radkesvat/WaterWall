#pragma once

#include "MuxCommon/mux_limits.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

typedef struct mux_parent_output_s
{
    struct mux_output_binding_s *binding;
    wloop_deferred_t       turn;
    tunnel_t              *owner;
    line_t                *carrier;
    uint64_t               throttle_started_us;
    uint64_t               last_throttle_us;
    bool                   sources_throttled;
    bool                   pumping;
    bool                         upstream;
} mux_parent_output_t;

/* Encoded Reactive frames and any later handoffs share this direction.
 * Credit owns separate packed queues but uses the same carrier observations. */
static inline size_t muxOutputCharge(const mux_parent_output_t *output)
{
    return lineInputCost(output->carrier, output->upstream).charge;
}

/* Only undelivered output is a drainable backlog. A downstream decoder
 * may have to receive another frame to consume its charged prefix. */
static inline size_t muxOutputBacklog(const mux_parent_output_t *output)
{
    return lineQueuedCost(output->carrier, output->upstream).charge;
}

static inline size_t muxOutputBytes(const mux_parent_output_t *output)
{
    return lineQueuedCost(output->carrier, output->upstream).bytes;
}

static inline size_t muxOutputCount(const mux_parent_output_t *output)
{
    return lineQueuedPayloadCount(output->carrier, output->upstream);
}

/* A batch needs a WW record for each frame. Check before encoding
 * consumes any part of the application buffer, including on 32-bit. */
static inline bool muxOutputFits(size_t used, size_t frames_charge, size_t frames, size_t record_charge, size_t limit)
{
    return used <= limit && frames_charge <= limit - used && frames &&
           record_charge <= (limit - used - frames_charge) / frames;
}

static inline bool muxParentOutputBusy(const mux_parent_output_t *output)
{
    return output->pumping || wloopDeferPending(&output->turn) ||
           tunnelNotifyPending(output->owner,
                               output->carrier,
                               output->upstream,
                               kNotifyTurn | kNotifyDelivery | kNotifyDeliveryOrParked | kNotifyWritable);
}

/* A runnable cross-line write serializes the carrier without applying
 * pressure to its source. A hold observed at UDP ingress can drop input. */
static inline bool muxOutputBlocked(tunnel_t *t, line_t *carrier, bool upstream)
{
    return tunnelConsumerPaused(t, carrier, upstream) || linePayloadParked(carrier, upstream);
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

static inline void muxParentOutputDestroy(mux_parent_output_t *output)
{
    if (wloopDeferPending(&output->turn))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &output->turn);
}
