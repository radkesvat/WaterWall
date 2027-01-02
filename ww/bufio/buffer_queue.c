/**
 * @file buffer_queue.c
 * @brief Implementation of the buffer queue for managing sbuf_t buffers.
 */

#include "buffer_queue.h"
#include "buffer_pool.h"
#include "loggers/internal_logger.h"
#include "splice_buffer.h"
#include "stc/common.h"
#include "tunnel.h"

enum
{
    kBufferQueueQCap = 8 // Initial capacity of the queue
};

void bufferqueueInitEmpty(buffer_queue_t *self)
{
    self->q            = ww_sbuffer_queue_t_init();
    self->total_len    = 0;
    self->total_charge = 0;
    self->budget       = NULL;
}

bool bufferqueueInit(buffer_queue_t *self, int init_capacity)
{
    if (init_capacity < 1)
    {
        init_capacity = kBufferQueueQCap;
    }

    bufferqueueInitEmpty(self);
    return bufferqueueReserveExtra(self, (size_t) init_capacity);
}

buffer_queue_t bufferqueueCreate(int init_capacity)
{
    buffer_queue_t bq;

    if (UNLIKELY(! bufferqueueInit(&bq, init_capacity)))
    {
        printError("buffer queue: initial capacity is unrepresentable");
        abortProgramNow(1);
    }
    return bq;
}

bool bufferqueueCanReserveExtra(const buffer_queue_t *self, size_t extra)
{
    const size_t size = (size_t) ww_sbuffer_queue_t_size(&self->q);
    /* STC rounds the ring to a power of two, reserves one empty slot and
     * computes its byte size in isize_t. Bound the rounded storage as well as
     * the entry count before calling its unchecked arithmetic. */
    const size_t maximum_capacity = (size_t) PTRDIFF_MAX / (2U * sizeof(*self->q.cbuf));
    return size <= maximum_capacity && extra <= maximum_capacity - size;
}

bool bufferqueueReserveExtra(buffer_queue_t *self, size_t extra)
{
    if (UNLIKELY(! bufferqueueCanReserveExtra(self, extra)))
    {
        return false;
    }

    return ww_sbuffer_queue_t_reserve(&self->q, (isize_t) (bufferqueueGetEntryCount(self) + extra));
}

void bufferqueueDestroy(buffer_queue_t *self)
{
    /*
     * Only resolve the worker pool when there is something to give back: an
     * empty queue must stay destroyable from anywhere, including teardown paths
     * that no longer hold a worker identity.
     */
    if (ww_sbuffer_queue_t_size(&self->q) > 0)
    {
        // Queued buffers are released on the worker that owns them, so the
        // identity is validated once and reused for every buffer.
        buffer_pool_t *pool = getCurrentWorkerBufferPool();
        c_foreach(i, ww_sbuffer_queue_t, self->q)
        {
            bufferpoolReuseBuffer(pool, *i.ref);
        }
    }

    if (self->budget != NULL)
        bufferbudgetRelease(self->budget, (buffer_budget_cost_t) {self->total_len, self->total_charge});
    ww_sbuffer_queue_t_drop(&self->q);
    bufferqueueInitEmpty(self);
}

/*
 * Reserving one slot first makes the insertion below infallible: STC only grows
 * when the ring is full, and after the reserve it provably is not. A NULL here
 * would mean the container itself is corrupt, and by
 * that point the Debug replacement has already destroyed the caller's original -
 * so there is nothing left to hand back and no honest failure to report.
 */
static void bufferqueueInsertReserved(sbuf_t *slot, const char *where)
{
    if (UNLIKELY(slot == NULL))
    {
        printError("buffer queue: %s failed after a successful reservation", where);
        abortProgramNow(1);
    }
}

static sbuf_t *bufferqueueTakeBuffer(sbuf_t *buf)
{
    if (sbufIsSplice(buf))
    {
        // Its private pipe already owns the body; ordinary duplication would copy metadata as payload.
    }
    else
    {
        BUFFER_WONT_BE_REUSED(buf);
    }
    return buf;
}

bool bufferqueueTryAttachBudget(buffer_queue_t *self, buffer_budget_t *budget)
{
    assert(self->budget == NULL && budget != NULL);
    if (! bufferbudgetTryAcquire(budget, (buffer_budget_cost_t) {self->total_len, self->total_charge}))
        return false;
    self->budget = budget;
    return true;
}

void bufferqueueAttachBudget(buffer_queue_t *self, buffer_budget_t *budget)
{
    if (UNLIKELY(! bufferqueueTryAttachBudget(self, budget)))
    {
        LOGF("BufferQueue: required budget attachment failed");
        abortProgramNow(1);
    }
}

bool bufferqueueTryRebindBudget(buffer_queue_t *self, buffer_budget_t *destination)
{
    assert(self->budget != NULL && destination != NULL);
    if (self->budget == destination)
        return true;
    const buffer_budget_cost_t cost = {self->total_len, self->total_charge};
    if (! bufferbudgetTryAcquire(destination, cost))
        return false;
    bufferbudgetRelease(self->budget, cost);
    self->budget = destination;
    return true;
}

static bool bufferqueueTryInsert(buffer_queue_t *self, sbuf_t **b, bool front, buffer_budget_reservation_t *reservation)
{
    const buffer_budget_cost_t cost = bufferbudgetGetCost(*b);
    if (self->total_charge > SIZE_MAX - cost.charge || self->total_len > SIZE_MAX - cost.bytes)
        return false;
    if (reservation != NULL)
    {
        assert(self->budget != NULL && reservation->budget == self->budget);
        assert(reservation->cost.bytes == cost.bytes && reservation->cost.charge == cost.charge);
    }
    else if (self->budget != NULL && ! bufferbudgetTryAcquire(self->budget, cost))
        return false;

    if (! bufferqueueReserveExtra(self, 1))
    {
        if (self->budget != NULL && reservation == NULL)
            bufferbudgetRelease(self->budget, cost);
        return false;
    }
    // All fallible steps precede Debug allocation replacement.
    sbuf_t *entry = bufferqueueTakeBuffer(*b);
    assert(sbufGetQueueCharge(entry) == cost.charge);
    sbuf_t **slot =
        front ? ww_sbuffer_queue_t_push_front(&self->q, entry) : ww_sbuffer_queue_t_push_back(&self->q, entry);
    bufferqueueInsertReserved((sbuf_t *) slot, "insert");
    self->total_len += cost.bytes;
    self->total_charge += cost.charge;
    if (reservation != NULL)
        *reservation = (buffer_budget_reservation_t) {0};
    *b = entry;
    return true;
}

bool bufferqueueTryPushBack(buffer_queue_t *self, sbuf_t **b)
{
    return bufferqueueTryInsert(self, b, false, NULL);
}

bool bufferqueueTryPushFront(buffer_queue_t *self, sbuf_t **b)
{
    return bufferqueueTryInsert(self, b, true, NULL);
}

bool bufferqueueTryPushBackReserved(buffer_queue_t *self, sbuf_t **b, buffer_budget_reservation_t *reservation)
{
    return bufferqueueTryInsert(self, b, false, reservation);
}

bool bufferqueueTryPushFrontReserved(buffer_queue_t *self, sbuf_t **b, buffer_budget_reservation_t *reservation)
{
    return bufferqueueTryInsert(self, b, true, reservation);
}

sbuf_t *bufferqueuePushBack(buffer_queue_t *self, sbuf_t *b)
{
    if (UNLIKELY(! bufferqueueTryPushBack(self, &b)))
    {
        printError("buffer queue: failed to admit %zu byte(s) with no per-flow recovery path", sbufGetLength(b));
        abortProgramNow(1);
    }
    return b;
}

sbuf_t *bufferqueuePushFront(buffer_queue_t *self, sbuf_t *b)
{
    if (UNLIKELY(! bufferqueueTryPushFront(self, &b)))
    {
        printError("buffer queue: failed to readmit %zu byte(s) with no per-flow recovery path", sbufGetLength(b));
        abortProgramNow(1);
    }
    return b;
}

static sbuf_t *bufferqueuePop(buffer_queue_t *self, buffer_budget_reservation_t *reservation)
{
    if (UNLIKELY(ww_sbuffer_queue_t_size(&self->q) == 0))
    {
        return NULL;
    }
    sbuf_t                    *b    = ww_sbuffer_queue_t_pull_front(&self->q);
    const buffer_budget_cost_t cost = bufferbudgetGetCost(b);
    assert(self->total_len >= cost.bytes && self->total_charge >= cost.charge);
    self->total_len -= cost.bytes;
    self->total_charge -= cost.charge;
    if (self->budget != NULL)
    {
        if (reservation != NULL)
            *reservation = (buffer_budget_reservation_t) {self->budget, cost};
        else
            bufferbudgetRelease(self->budget, cost);
    }
    return b;
}

sbuf_t *bufferqueuePopFront(buffer_queue_t *self)
{
    return bufferqueuePop(self, NULL);
}

sbuf_t *bufferqueuePopFrontReserved(buffer_queue_t *self, buffer_budget_reservation_t *reservation)
{
    assert(self->budget != NULL && reservation->budget == NULL);
    return bufferqueuePop(self, reservation);
}

const sbuf_t *bufferqueueFront(const buffer_queue_t *self)
{
    if (UNLIKELY(ww_sbuffer_queue_t_size(&self->q) == 0))
    {
        return NULL;
    }
    return *ww_sbuffer_queue_t_front(&self->q);
}

void bufferqueueConsumeFrontPrefix(buffer_queue_t *self, size_t bytes)
{
    assert(bufferqueueGetEntryCount(self) > 0);
    sbuf_t *front = *ww_sbuffer_queue_t_front(&self->q);
    assert(! sbufIsSplice(front) && bytes > 0 && bytes < sbufGetLength(front));
    sbufShiftRight(front, bytes);
    self->total_len -= bytes;
    if (self->budget != NULL)
        bufferbudgetReleaseBytes(self->budget, bytes);
}

size_t bufferqueueBackTailroom(const buffer_queue_t *self)
{
    if (ww_sbuffer_queue_t_size(&self->q) == 0)
        return 0;
    const sbuf_t *tail = *ww_sbuffer_queue_t_back(&self->q);
    return sbufIsSplice(tail) ? 0 : sbufGetTailroom(tail);
}

bool bufferqueueTryAppendToBack(buffer_queue_t *self, sbuf_t *source, size_t bytes)
{
    if (bytes == 0)
        return true;
    if (bytes > sbufGetLength(source) || bytes > bufferqueueBackTailroom(self) || bytes > SIZE_MAX - self->total_len)
        return false;
    if (self->budget != NULL && ! bufferbudgetTryAcquire(self->budget, (buffer_budget_cost_t) {bytes, 0}))
        return false;
    sbuf_t *tail = *ww_sbuffer_queue_t_back(&self->q);
    assert(source != tail);
    if (sbufIsSplice(source))
        sbufSpliceReadToBuffer(source, tail, bytes);
    else
        sbufMoveTo(tail, source, bytes);
    self->total_len += bytes;
    return true;
}

size_t bufferqueueGetEntryCount(const buffer_queue_t *self)
{
    return (size_t) (ww_sbuffer_queue_t_size(&self->q));
}

size_t bufferqueueGetLength(const buffer_queue_t *self)
{
    return self->total_len;
}

size_t bufferqueueGetCharge(const buffer_queue_t *self)
{
    return self->total_charge;
}
