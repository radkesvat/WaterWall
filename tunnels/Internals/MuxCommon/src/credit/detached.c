#include "MuxCommon/mux_line.h"

#include "internal.h"

void muxDetachedInit(mux_detached_t *detached, const mux_limits_t *limits, mux_memory_budget_t *memory)
{
    detached->limits = limits;
    detached->memory = memory;
    bufferbudgetInit(&detached->budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
}

void muxDetachedCheck(const mux_detached_t *detached)
{
    const buffer_budget_cost_t   usage  = bufferbudgetGetUsage(&detached->budget);
    const mux_deferred_closes_t *closes = &detached->closes;
    if (UNLIKELY(usage.bytes || usage.charge || detached->blocked_count || detached->blocked_charge || closes->head ||
                 closes->tail || closes->running || wloopDeferPending(&closes->wakeup)))
    {
        LOGF("Credit Mux: outstanding detached child work after drain "
             "(bytes=%zu charge=%zu blocked-children=%zu blocked-charge=%zu)",
             usage.bytes,
             usage.charge,
             detached->blocked_count,
             detached->blocked_charge);
        abortProgramNow(1);
    }
}

static void deferChild(mux_line_t *child)
{
    mux_deferred_closes_t *closes = &child->detached->closes;
    muxDeferredCloseAdd(closes, &child->deferred_close, child->l);
    muxDeferredClosesSchedule(closes, child->t, lineGetWID(child->l));
}

/* A paused child cannot pop or append. Its charge stays fixed until release,
 * and it still consumes a child slot when the packed queue is empty. */
static void releaseBlockedQuota(mux_line_t *child)
{
    mux_detached_t *detached = child->detached;
    const size_t    charge   = bufferqueueGetCharge(&child->packed);
    if (UNLIKELY(! detached->blocked_count || detached->blocked_charge < charge))
    {
        LOGF("Credit Mux: blocked child quota underflow");
        abortProgramNow(1);
    }
    --detached->blocked_count;
    detached->blocked_charge -= charge;
    child->detached_blocked = false;
}

void muxReleaseDetachedChild(mux_line_t *child)
{
    mux_detached_t *detached = child->detached;
    muxDeferredCloseRemove(&detached->closes, &child->deferred_close);
    if (child->detached_blocked)
        releaseBlockedQuota(child);
    if (child->packed.budget)
    {
        assert(child->packed.budget == &detached->budget);
        muxDetachedQueueDestroy(detached->memory, &child->packed);
    }
}

/* Refusal discards the suffix now. The caller arranges Abort in the
 * child's turn so no sibling sees a partially detached group. */
static bool setBlocked(mux_line_t *child, bool paused)
{
    if (child->detached_blocked == paused)
        return true;
    if (! paused)
    {
        releaseBlockedQuota(child);
        return true;
    }

    mux_detached_t     *detached = child->detached;
    const mux_limits_t *limits   = detached->limits;
    const size_t        charge   = bufferqueueGetCharge(&child->packed);
    if ((limits->detached_child_limit &&
         muxQueueChargeWouldReachLimit(detached->blocked_count, 1, limits->detached_child_limit)) ||
        (limits->detached_buffer_limit &&
         muxQueueChargeWouldReachLimit(detached->blocked_charge, charge, limits->detached_buffer_limit)))
    {
        LOGW("Credit Mux: aborting detached child cid %u at worker backlog limit "
             "(child-retained-charge=%zu blocked-children=%zu blocked-charge=%zu child-limit=%u charge-limit=%u)",
             (unsigned int) child->connection_id,
             charge,
             detached->blocked_count,
             detached->blocked_charge,
             limits->detached_child_limit,
             limits->detached_buffer_limit);
        muxDetachedQueueDestroy(detached->memory, &child->packed);
        child->close_state = kMuxChildCloseLocalPending;
        return false;
    }

    // Every blocked queue is already charged to this worker's budget.
    assert(charge <= bufferbudgetGetUsage(&detached->budget).charge - detached->blocked_charge);
    ++detached->blocked_count;
    detached->blocked_charge += charge;
    child->detached_blocked = true;
    return true;
}

static void detachCreditChild(mux_line_t *child, mux_detached_t *detached)
{
    assert(child->close_state == kMuxChildCloseOpen && ! child->deferred_close.line);
    mux_parent_state_t *state      = child->parent->parent_state;
    const bool          upstream   = ! muxToCarrierUpstream(child->parent);
    const bool          departed   = tunnelStreamReaderGone(child->t, child->l, upstream);
    const bool          incomplete = muxCreditHasIncompleteData(state->credit, child->connection_id);
    tunnelCancelNotify(child->t, child->l, upstream, kNotifyDelivery | kNotifyPressure | kNotifyReaderGone);
    muxLeaveConnection(child);
    child->detached    = detached;
    child->close_state = kMuxChildCloseDetached;

    // A departed reader can still owe an earlier parked write. Preserve
    // that write with an ordered close. A live reader needs the missing bytes.
    if (departed || incomplete)
    {
        muxDetachedQueueDestroy(detached->memory, &child->packed);
        if (! departed)
            child->close_state = kMuxChildCloseLocalPending;
        return;
    }
    if (UNLIKELY(! bufferqueueTryRebindBudget(&child->packed, &detached->budget)))
    {
        LOGF("Credit Mux: detached queue accounting overflow");
        abortProgramNow(1);
    }
    if (setBlocked(child, tunnelConsumerPaused(child->t, child->l, upstream)))
        muxWatchChild(child);
}

line_t *muxDetachCreditParent(mux_line_t *parent)
{
    mux_parent_state_t *state      = parent->parent_state;
    mux_detached_t     *detached   = &state->credit->config.worker->detached;
    const bool          defer      = muxChildCount(parent) > 1;
    line_t             *only_child = NULL;

    // Transfer the reservation before discarding any queue. Finish on one
    // sibling can close another, so publish the whole group before delivery.
    discard muxMemoryDetachQueues(detached->memory, &state->memory_charge, &state->packed_budget);
    while (parent->child_next)
    {
        mux_line_t *child = parent->child_next;
        detachCreditChild(child, detached);
        if (defer)
            muxDeferredCloseAdd(&detached->closes, &child->deferred_close, child->l);
        else
        {
            only_child = child->l;
            lineRef(only_child);
        }
    }
    if (defer)
        muxDeferredClosesSchedule(&detached->closes, parent->t, lineGetWID(parent->l));
    return only_child;
}

void muxDetachedProgress(mux_line_t *child)
{
    const bool up = child->role->orientation == kMuxChildrenTowardNext;
    if (tunnelNotified(child->t, child->l, up, kNotifyPressure) &&
        setBlocked(child, tunnelConsumerPaused(child->t, child->l, up)))
        muxWatchChild(child);
    // A writable child can drain. A rejected one needs its Abort turn.
    if (! child->detached_blocked && ! child->deferred_close.line)
        deferChild(child);
}

/* Recheck pressure after every handoff. A parked delivery waits for its
 * direction, while older runnable work gets a turn before the next batch. */
static bool waitForPackedDelivery(mux_line_t *child, bool upstream)
{
    tunnel_t  *t      = child->t;
    line_t    *line   = child->l;
    const bool paused = tunnelConsumerPaused(t, line, upstream);
    if (paused != child->detached_blocked)
    {
        if (! setBlocked(child, paused))
        {
            deferChild(child);
            return true;
        }
        muxWatchChild(child);
    }
    if (paused || tunnelNotifyPending(t, line, upstream, kNotifyDelivery))
        return true;
    if (! tunnelDispatchHasRunnableEntries(line))
    {
        if (tunnelPayloadPending(line, upstream))
        {
            const bool waiting = tunnelNotifyDelivery(t, line, upstream, false);
            discard    waiting; // The inventory still owns shutdown.
            return true;
        }
        if (! bufferqueueGetEntryCount(&child->packed) || tunnelDispatchCanStartBatch(line))
            return false;
    }
    deferChild(child);
    return true;
}

void muxDeliverDetachedChild(tunnel_t *t, line_t *line)
{
    mux_line_t *child = lineGetState(line, t);
    assert(child->is_child && ! child->parent && ! child->deferred_close.line);
    if (child->close_state == kMuxChildCloseLocalPending)
    {
        tunnelFailLine(t, line);
        return;
    }

    const bool upstream = child->role->orientation == kMuxChildrenTowardNext;
    // The reader can leave between parent loss and any deferred turn.
    if (tunnelStreamReaderGone(t, line, upstream))
    {
        tunnelCloseFrom(t, line);
        return;
    }

    size_t   bytes   = 0;
    unsigned entries = 0;
    while (! waitForPackedDelivery(child, upstream))
    {
        if (! bufferqueueGetEntryCount(&child->packed))
        {
            tunnelCloseFrom(t, line);
            return;
        }
        if (muxTurnFull(bytes, entries))
        {
            deferChild(child);
            break;
        }
        sbuf_t *buf = muxDetachedQueuePop(child->detached->memory, &child->packed);
        ++entries;
        bytes += sbufGetLength(buf);
        muxHandoff(t, line, upstream, buf);
    }
    muxSyncChildSource(child);
}
