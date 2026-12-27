#include "MuxCommon/mux_memory.h"

#include "MuxCommon/mux_settings.h"
#include "loggers/network_logger.h"

void muxMemoryBudgetInit(mux_memory_budget_t *budget, uint64_t limit, uint32_t receive_limit, uint32_t write_limit)
{
    budget->limit         = limit;
    budget->parent_charge = (uint64_t) receive_limit + write_limit;
    atomic_init(&budget->used, 0);
    atomicLogRateLimiterInitialize(&budget->refusal_log);
}

bool muxMemoryAcquire(mux_memory_budget_t *budget, uint64_t charge)
{
    if (! budget->limit || ! charge)
        return true;
    // The counter only grants capacity. No protocol state crosses workers.
    uint64_t used = atomicLoadU64Relaxed(&budget->used);
    do
    {
        if (used > budget->limit || charge > budget->limit - used)
            return false;
    } while (! atomicCompareExchangeWeakU64Explicit(
        &budget->used, &used, used + charge, memory_order_relaxed, memory_order_relaxed));
    return true;
}

bool muxMemoryReserveParent(mux_memory_budget_t *budget, const node_t *node)
{
    if (muxMemoryAcquire(budget, budget->parent_charge))
        return true;
    if (atomicLogRateLimiterShouldLog(&budget->refusal_log, 5000))
        LOGW("Mux: no room for another parent (node=%s memory-budget=%llu reserved=%llu per-parent=%llu)",
             muxNodeLabel(node),
             (unsigned long long) budget->limit,
             (unsigned long long) atomicLoadU64Relaxed(&budget->used),
             (unsigned long long) budget->parent_charge);
    return false;
}

uint64_t muxMemoryInitParent(const mux_memory_budget_t *budget, buffer_budget_t *queues, uint32_t receive_limit,
                             bool credit)
{
    // Packed Credit queues keep a strict bound. WW admits an exact fit
    // against the Reactive receive budget, including carrier assembly.
    const size_t limit = credit ? receive_limit - 1U : receive_limit ? receive_limit : SIZE_MAX;
    bufferbudgetInit(queues, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = limit});

    // Credit staging can outlive the line. Its pump owns the write portion.
    return credit ? receive_limit : budget->parent_charge;
}

void muxMemoryRelease(mux_memory_budget_t *budget, uint64_t charge)
{
    if (! budget->limit || ! charge)
        return;
    if (UNLIKELY(atomicSubU64Explicit(&budget->used, charge, memory_order_relaxed) < charge))
    {
        LOGF("Mux: node memory reservation underflow");
        abortProgramNow(1);
    }
}

void muxMemoryCheckEmpty(const mux_memory_budget_t *budget)
{
    if (UNLIKELY(atomicLoadU64Relaxed(&budget->used) != 0))
    {
        LOGF("Mux: node destroyed with outstanding memory reservations");
        abortProgramNow(1);
    }
}

size_t muxMemoryDetachQueues(const mux_memory_budget_t *budget, uint64_t *parent_charge, const buffer_budget_t *queues)
{
    const size_t charge = bufferbudgetGetUsage(queues).charge;
    if (! budget->limit)
        return charge;
    if (UNLIKELY(charge > *parent_charge))
    {
        LOGF("Mux: detached queues exceed parent reservation");
        abortProgramNow(1);
    }
    *parent_charge -= charge;
    return charge;
}

sbuf_t *muxDetachedQueuePop(mux_memory_budget_t *budget, buffer_queue_t *queue)
{
    sbuf_t *buf = bufferqueuePopFront(queue);
    muxMemoryRelease(budget, sbufGetQueueCharge(buf));
    return buf;
}

void muxDetachedQueueDestroy(mux_memory_budget_t *budget, buffer_queue_t *queue)
{
    const size_t charge = bufferqueueGetCharge(queue);
    bufferqueueDestroy(queue);
    muxMemoryRelease(budget, charge);
}
