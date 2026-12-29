#pragma once

#include "MuxCommon/mux_limits.h"
#include "MuxCommon/mux_memory.h"
#include "MuxCommon/mux_wire.h"

typedef struct mux_receive_binding_s mux_receive_binding_t;

/* A binding can survive its Mux endpoint and even the carrier. Its
 * worker and node live through the last normal line's owner drain. */
typedef struct
{
    buffer_budget_t detached;
    size_t          bindings;
    size_t          detached_count;
    size_t          blocked_count;
    size_t          blocked_charge;
} mux_reactive_worker_t;

typedef struct
{
    tunnel_t              *owner;
    buffer_budget_t        budget;
    mux_receive_binding_t *head;
    mux_reactive_worker_t *worker;
    mux_memory_budget_t   *memory;
    const mux_limits_t    *limits;
    bool                   detached;
} mux_receive_group_t;

static inline void muxReactiveWorkerInit(mux_reactive_worker_t *worker)
{
    bufferbudgetInit(&worker->detached, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
}

void muxReactiveWorkerCheck(const mux_reactive_worker_t *worker);
size_t muxReactiveClosingCount(const mux_receive_group_t *group);

/* A whole extracted ordinary range can retain a much larger read
 * allocation. Compact beneficial tiers before handing it to WW. */
static inline sbuf_t *muxPrepareQueuedPayload(buffer_pool_t *pool, sbuf_t *buf)
{
    if (sbufIsSplice(buf))
        return buf;
    const uint32_t    length  = sbufGetLength(buf);
    const uint16_t    padding = sbufGetInitialHeadroom(buf);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(pool, length, padding, &fit) || ! fit.pooled ||
        fit.allocation_charge >= sbufGetAllocationCharge(buf))
        return buf;

    sbuf_t *retained = bufferpoolGetBestFit(pool, fit.payload_capacity, fit.left_padding);
    assert(length <= sbufGetWritableCapacity(retained));
    memoryCopyLarge(sbufGetMutablePtr(retained), sbufGetRawPtr(buf), length);
    sbufSetLength(retained, length);
    bufferpoolReuseBuffer(pool, buf);
    return retained;
}
