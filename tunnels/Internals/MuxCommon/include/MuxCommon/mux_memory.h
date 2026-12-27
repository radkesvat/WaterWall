#pragma once

#include "wwapi.h"

/* One immutable limit per node. Only the aggregate reservation is shared
 * between workers. Each queue and its buffer_budget_t stay worker-local. */
typedef struct mux_memory_budget_s
{
    uint64_t                  limit;
    uint64_t                  parent_charge;
    atomic_ullong             used;
    atomic_log_rate_limiter_t refusal_log;
} mux_memory_budget_t;

void     muxMemoryBudgetInit(mux_memory_budget_t *budget, uint64_t limit, uint32_t receive_limit, uint32_t write_limit);
bool     muxMemoryAcquire(mux_memory_budget_t *budget, uint64_t charge);
bool     muxMemoryReserveParent(mux_memory_budget_t *budget, const node_t *node);
uint64_t muxMemoryInitParent(const mux_memory_budget_t *budget, buffer_budget_t *queues, uint32_t receive_limit,
                             bool credit);
void     muxMemoryRelease(mux_memory_budget_t *budget, uint64_t charge);
void     muxMemoryCheckEmpty(const mux_memory_budget_t *budget);

/* Parent loss transfers the attached queue charge to the surviving queues
 * without releasing and reacquiring capacity on the shared counter. */
size_t muxMemoryDetachQueues(const mux_memory_budget_t *budget, uint64_t *parent_charge, const buffer_budget_t *queues);
sbuf_t *muxDetachedQueuePop(mux_memory_budget_t *budget, buffer_queue_t *queue);
void    muxDetachedQueueDestroy(mux_memory_budget_t *budget, buffer_queue_t *queue);
