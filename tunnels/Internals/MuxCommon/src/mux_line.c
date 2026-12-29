#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

static void closeCreditChild(tunnel_t *t, line_t *line, bool failed);

void muxInitLine(mux_line_t *ls, const mux_limits_t *limits, mux_memory_budget_t *budget, mux_reactive_worker_t *worker,
                 bool credit, bool keepalive, uint64_t *generation)
{
    bufferqueueInitEmpty(&ls->packed);
    if (ls->is_child)
    {
        if (generation && ! credit)
            ls->pressure = memoryAllocateZero(sizeof(*ls->pressure));
        return;
    }
    mux_parent_state_t *state = memoryAllocateZero(sizeof(*state));
    ls->parent_state          = state;
    state->limits             = limits;
    state->keepalive          = keepalive;
    if (! credit)
    {
        state->receive         = memoryAllocateZero(sizeof(*state->receive));
        state->receive->owner  = ls->t;
        state->receive->worker = worker;
        state->receive->memory = budget;
        state->receive->limits = limits;
    }
    state->memory_charge = muxMemoryInitParent(
        budget, credit ? &state->packed_budget : &state->receive->budget, limits->parent_buffer_limit, credit);
    state->output.owner    = ls->t;
    state->output.carrier  = ls->l;
    state->output.upstream = muxToCarrierUpstream(ls);
    if (! credit && ! muxReactiveBindOutput(ls, budget))
        ls->parent_finishing = true;
    state->child_map = mux_child_map_t_init();
    if (generation)
        state->pressure = (mux_pressure_t) {
            .output     = &state->output,
            .generation = ++*generation,
            .wid        = lineGetWID(ls->l),
            .client     = muxToCarrierUpstream(ls),
        };
}

void muxInitCredit(mux_line_t *parent, mux_credit_worker_t *worker, mux_memory_budget_t *budget, bool keepalive,
                   bool adaptive)
{
    mux_parent_state_t       *state  = parent->parent_state;
    const mux_limits_t       *limits = state->limits;
    const mux_role_t         *role   = parent->role;
    const mux_credit_config_t config = {
        .worker           = worker,
        .output           = &state->output,
        .memory_budget    = budget->limit ? budget : NULL,
        .pressure         = &state->pressure,
        .orientation      = role->orientation,
        .slots            = limits->max_children,
        .child_limit      = limits->child_buffer_limit,
        .resume_threshold = limits->child_buffer_resume_threshold,
        .parent_limit     = limits->parent_buffer_limit,
        .write_limit      = limits->parent_write_limit,
        .keepalive        = keepalive,
        .adaptive_window  = adaptive,
        .open             = role->open,
        .close            = closeCreditChild,
        .loss             = role->loss,
        .activity         = role->activity,
        .pong             = role->pong,
        .idle             = role->idle,
    };
    state->credit = muxCreditCreate(parent->t, parent->l, &config);
}

/* Received Finish can still owe ordered input to existing children.
 * WW invokes parent cleanup once that input has settled. */
void muxFinishParentInput(mux_line_t *parent)
{
    assert(! parent->is_child);
    parent->parent_finishing = true;
    if (parent->parent_state->credit)
        muxCreditFinishInput(parent->parent_state->credit);
    else
        muxReactiveFinishInput(parent);
}

void muxDestroyLine(mux_line_t *ls, mux_memory_budget_t *budget)
{
    mux_parent_state_t *state = ls->parent_state;
    if (UNLIKELY(ls->deferred_close.line || ls->child_prev || ls->child_next || ls->parent || ls->children_count ||
                 ls->binding || ls->writer))
    {
        LOGF("Mux: destroying a line while linked to a parent, children or a deferred notification");
        abortProgramNow(1);
    }
    if (UNLIKELY(ls->child_flow.parent_write_paused || ls->child_flow.hold_prev || ls->child_flow.hold_next ||
                 (state && (state->local_holds.count || state->local_holds.head || state->local_holds.tail))))
    {
        LOGF("Mux: destroying state with local source holds still linked");
        abortProgramNow(1);
    }
    if (UNLIKELY(ls->is_child != (state == NULL) || (state && mux_child_map_t_size(&state->child_map))))
    {
        LOGF("Mux: incorrect parent state or nonempty CID index during destruction");
        abortProgramNow(1);
    }
    if (UNLIKELY(bufferqueueGetCharge(&ls->packed) || bufferqueueGetLength(&ls->packed) ||
                 bufferqueueGetEntryCount(&ls->packed)))
    {
        LOGF("Mux: destroying a line with retained child data");
        abortProgramNow(1);
    }
    if (state)
    {
        const buffer_budget_cost_t usage = bufferbudgetGetUsage(&state->packed_budget);
        if (UNLIKELY(usage.bytes || usage.charge || state->receive || state->writer_head || state->writer_tail))
        {
            LOGF("Mux: destroying parent with retained child queues (bytes=%zu charge=%zu)", usage.bytes, usage.charge);
            abortProgramNow(1);
        }
        if (state->credit)
            muxCreditDestroy(state->credit);
        muxReactiveUnlinkOutput(&state->output);
        muxParentOutputDestroy(&state->output);
        mux_child_map_t_drop(&state->child_map);
        muxMemoryRelease(budget, state->memory_charge);
        memoryFree(state);
    }
    if (ls->pressure)
        memoryFree(ls->pressure);
    bufferqueueDestroy(&ls->packed);
    lineZeroState(ls, sizeof(*ls));
}

buffer_budget_cost_t muxChildQueueUsage(const mux_parent_state_t *state)
{
    if (state->credit)
        return bufferbudgetGetUsage(&state->packed_budget);
    buffer_budget_cost_t used = bufferbudgetGetUsage(&state->receive->budget);
    assert(used.charge >= state->assembly_charge);
    used.charge -= state->assembly_charge;
    return used;
}

void muxIndexChild(mux_line_t *parent, mux_line_t *child)
{
    assert(child != NULL && parent != NULL && child->is_child && (parent->is_child == false));
    if (UNLIKELY(parent->parent_state == NULL || parent->children_count == UINT32_MAX ||
                 muxFindChildByConnectionId(parent, child->connection_id) != NULL))
    {
        LOGF("Mux: duplicate CID insertion or parent child-count overflow");
        abortProgramNow(1);
    }
    if (UNLIKELY(! mux_child_map_t_insert(&parent->parent_state->child_map, child->connection_id, child).inserted))
    {
        LOGF("Mux: failed to publish child CID index entry");
        abortProgramNow(1);
    }
    child->parent = parent;

    child->child_next = parent->child_next;
    child->child_prev = NULL;

    if (parent->child_next != NULL)
    {
        parent->child_next->child_prev = child;
    }

    parent->child_next = child;

    parent->children_count++;
}

void muxWaitForConsumer(mux_line_t *child, bool upstream)
{
    const bool waiting = tunnelNotifyPressure(child->t, child->l, upstream, false);
    discard    waiting; // Refusal leaves this association to cleanup or worker drain.
}

/* A live CID can owe wire feedback even with no queued bytes. Credit
 * sessions own their decision until a packed drain loses its parent. */
void muxWatchChild(mux_line_t *child)
{
    tunnel_t  *t    = child->t;
    line_t    *line = child->l;
    const bool up   = child->role->orientation == kMuxChildrenTowardNext;
    if (! lineCanStartWork(line, t))
        return;
    if (child->parent && child->parent->parent_state->credit)
    {
        muxCreditObserve(child->parent->parent_state->credit, child->connection_id);
        return;
    }
    if (tunnelCanSend(t, line, up))
        muxWaitForConsumer(child, up);
    if (child->binding)
        muxReactiveObserve(child);
}

bool muxJoinConnection(mux_line_t *parent, mux_line_t *child)
{
    mux_parent_state_t *state = parent->parent_state;
    if (! state->credit && ! muxReactiveBind(parent, child))
        return false;
    muxIndexChild(parent, child);
    if (state->credit)
    {
        bufferqueueAttachBudget(&child->packed, &state->packed_budget);
        muxCreditAttach(state->credit, child->connection_id, child->l, &child->child_flow, &child->packed);
    }
    else if (state->output.sources_throttled)
    {
        // A producer can submit already-read bytes from Init or Est.
        muxHoldAdd(&state->local_holds, &child->child_flow);
        tunnelHoldInput(child->t, child->l, muxToCarrierUpstream(parent));
    }
    if (muxToCarrierUpstream(parent))
        muxWatchChild(child);
    return true;
}

void muxLeaveConnection(mux_line_t *child)
{
    if (UNLIKELY(child == NULL || ! child->is_child || child->parent == NULL))
    {
        LOGF("Mux: attempted to unlink a child without a live parent link");
        abortProgramNow(1);
    }

    mux_line_t          *parent  = child->parent;
    mux_child_map_t_iter indexed = mux_child_map_t_find(&parent->parent_state->child_map, child->connection_id);
    if (UNLIKELY(indexed.ref == mux_child_map_t_end(&parent->parent_state->child_map).ref ||
                 indexed.ref->second != child))
    {
        LOGF("Mux: child CID index disagrees with ownership list");
        abortProgramNow(1);
    }
    mux_child_map_t_erase_at(&parent->parent_state->child_map, indexed);
    if (child->binding)
        muxReactiveUnlink(child);
    muxHoldRemove(&parent->parent_state->local_holds, &child->child_flow);

    if (child->child_prev != NULL)
    {
        child->child_prev->child_next = child->child_next;
    }
    else
    {
        child->parent->child_next = child->child_next;
    }

    if (child->child_next != NULL)
    {
        child->child_next->child_prev = child->child_prev;
    }

    if (UNLIKELY(child->parent->children_count == 0))
    {
        LOGF("Mux: parent child-count underflow");
        abortProgramNow(1);
    }
    child->parent->children_count--;

    child->parent     = NULL;
    child->child_prev = NULL;
    child->child_next = NULL;
}

static void muxDetachChild(mux_line_t *child, bool reset)
{
    mux_parent_state_t *state = child->parent->parent_state;
    if (state->credit)
    {
        assert(child->packed.budget == &state->packed_budget);
        muxCreditDetach(state->credit, child->connection_id, reset);
    }
    muxLeaveConnection(child);
    bufferqueueDestroy(&child->packed);
}

/* A Credit session must drop its pointer before returning to the pump.
 * The WW close can wait for an earlier Init or an independent worker turn. */
static void closeCreditChild(tunnel_t *t, line_t *line, bool failed)
{
    mux_line_t *child    = lineGetState(line, t);
    const bool  upstream = muxToCarrierUpstream(child->parent);
    muxDetachChild(child, true);
    child->close_state = kMuxChildCloseLocalPending;
    if (failed)
        tunnelFailLine(t, line);
    else
    {
        tunnelDiscardInput(t, line, upstream);
        tunnelCloseFrom(t, line);
    }
}

void muxCleanupAssociation(mux_line_t *child, line_cleanup_reason_t reason)
{
    mux_line_t     *parent  = child->parent;
    tunnel_t       *t       = child->t;
    line_t         *carrier = parent->l;
    const bool      close   = child->open_frame_submitted && child->close_state == kMuxChildCloseOpen;
    const mux_cid_t cid     = child->connection_id;
    lineRef(carrier);
    muxDetachChild(child, reason == kLineCleanupAbort);
    if (muxParentActive(t, carrier))
    {
        if (parent->parent_state->credit)
            muxCreditPump(parent->parent_state->credit);
        else
        {
            if (close)
                discard muxReactiveSendClose(t, carrier, cid, true);
            if (muxParentActive(t, carrier))
                muxReactiveWakeWriter(parent);
            if (muxParentActive(t, carrier) && ! parent->children_count && parent->role->idle)
                parent->role->idle(t, carrier);
        }
    }
    lineUnref(carrier);
}

mux_line_t *muxFindChildByConnectionId(mux_line_t *parent, mux_cid_t cid)
{
    assert(parent != NULL && ! parent->is_child && parent->parent_state != NULL);
    mux_child_map_t_iter found = mux_child_map_t_find(&parent->parent_state->child_map, cid);
    return found.ref == mux_child_map_t_end(&parent->parent_state->child_map).ref ? NULL : found.ref->second;
}

bool muxDetachCreditChild(mux_line_t *child, mux_memory_budget_t *budget)
{
    mux_parent_state_t *state = child->parent->parent_state;
    assert(child->close_state == kMuxChildCloseOpen || child->close_state == kMuxChildClosePeerDraining);
    assert(! child->deferred_close.line);
    const bool upstream   = ! muxToCarrierUpstream(child->parent);
    const bool departed   = tunnelStreamReaderGone(child->t, child->l, upstream);
    const bool incomplete = muxCreditHasIncompleteData(state->credit, child->connection_id);
    tunnelCancelNotify(child->t, child->l, upstream, kNotifyDelivery | kNotifyPressure | kNotifyReaderGone);
    muxLeaveConnection(child);

    // A departed reader no longer needs the private suffix. Its endpoint
    // can still owe an earlier parked write, which Abort would cancel.
    // Stage both outcomes until every sibling has detached.
    child->close_state = kMuxChildCloseParentGonePending;
    if (departed || incomplete)
    {
        muxDetachedQueueDestroy(budget, &child->packed);
        if (! departed)
            child->close_state = kMuxChildCloseLocalPending;
        return false;
    }
    muxWatchChild(child);
    return true;
}

bool muxBeginCreditDrain(mux_line_t *child)
{
    assert(child->is_child && ! child->parent);
    if (child->close_state == kMuxChildCloseLocalPending)
        tunnelFailLine(child->t, child->l);
    else if (tunnelStreamReaderGone(child->t, child->l, child->role->orientation == kMuxChildrenTowardNext))
        tunnelCloseFrom(child->t, child->l);
    else
        return true;
    return false;
}

void muxProtocolProgress(tunnel_t *t, line_t *line)
{
    mux_line_t *ls = lineGetState(line, t);
    if (! ls->is_child)
    {
        if (ls->parent_state->credit)
            muxCreditParentProgress(ls->parent_state->credit);
        else
            muxReactiveDrain(t, line);
        return;
    }
    const bool up = ls->role->orientation == kMuxChildrenTowardNext;
    if (ls->parent)
    {
        if (ls->parent->parent_state->credit)
            muxCreditChildProgress(ls->parent->parent_state->credit, ls->connection_id);
        else if (tunnelNotified(t, line, ! up, kNotifyTurn))
            muxReactiveFinishTurn(ls);
        else
            muxReactiveWireProgress(ls);
        return;
    }

    // Only Credit retains a detached packed queue. Its last handoff
    // or a pressure change can unblock the same deferred drain.
    if (ls->close_state == kMuxChildCloseLocalPending)
        return;
    if (tunnelNotified(t, line, up, kNotifyPressure))
    {
        ls->role->set_blocked(t, ls, tunnelConsumerPaused(t, line, up));
        if (ls->close_state == kMuxChildCloseLocalPending)
            return;
        muxWatchChild(ls);
    }
    if (! ls->detached_blocked && ls->close_state == kMuxChildCloseParentGoneDraining && ! ls->deferred_close.line)
        ls->role->defer(t, ls);
}

/* Ordinary queued feedback clears at a worker boundary. A parked
 * delivery waits for its own direction, without polling the worker or
 * blocking replies, other CIDs or the carrier's control frames. */
static bool waitForPackedDelivery(mux_line_t *child)
{
    line_t    *line     = child->l;
    const bool upstream = child->role->orientation == kMuxChildrenTowardNext;
    const bool paused   = tunnelConsumerPaused(child->t, line, upstream);
    if (paused != child->detached_blocked)
    {
        child->role->set_blocked(child->t, child, paused);
        if (child->close_state == kMuxChildCloseLocalPending)
            return true;
        // A handoff can change the level before its decision has entered.
        muxWatchChild(child);
    }
    if (child->detached_blocked || child->deferred_close.line ||
        tunnelNotifyPending(child->t, line, upstream, kNotifyDelivery))
        return true;

    if (! tunnelDispatchHasRunnableEntries(line))
    {
        if (tunnelPayloadPending(line, upstream))
        {
            const bool waiting = tunnelNotifyDelivery(child->t, line, upstream, false);
            discard    waiting; // The inventory still owns shutdown.
            return true;
        }
        if (! bufferqueueGetEntryCount(&child->packed) || tunnelDispatchCanStartBatch(line))
            return false;
    }
    child->role->defer(child->t, child);
    return true;
}

/* A nonempty drain rechecks the receiving level after each handoff. */
mux_child_drain_result_t muxDrainPacked(mux_line_t *child, mux_memory_budget_t *detached)
{
    assert(! child->parent && detached);
    if (waitForPackedDelivery(child))
        return kMuxChildDrainBlocked;

    buffer_queue_t *queue   = &child->packed;
    size_t          bytes   = 0;
    unsigned        entries = 0;
    do
    {
        if (bufferqueueGetEntryCount(queue))
        {
            if (muxTurnFull(bytes, entries))
            {
                child->role->defer(child->t, child);
                return kMuxChildDrainBlocked;
            }
            sbuf_t *buf = muxDetachedQueuePop(detached, queue);
            ++entries;
            bytes += sbufGetLength(buf);
            muxHandoff(child->t, child->l, child->role->orientation == kMuxChildrenTowardNext, buf);
            if (waitForPackedDelivery(child))
                return kMuxChildDrainBlocked;
        }

    } while (bufferqueueGetEntryCount(queue));
    return kMuxChildDrainReadyToFinish;
}
