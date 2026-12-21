#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"

void muxInitLine(mux_line_t *ls, const mux_limits_t *limits, mux_memory_budget_t *budget,
                 mux_deferred_closes_t *deferred, bool credit, uint64_t *generation)
{
    bufferqueueInitEmpty(&ls->pending_child_data);
    if (ls->is_child)
    {
        if (generation && ! credit)
            ls->pressure = memoryAllocateZero(sizeof(*ls->pressure));
        return;
    }
    mux_parent_state_t *state = memoryAllocateZero(sizeof(*state));
    ls->parent_state          = state;
    state->limits             = limits;
    state->deferred           = deferred;
    state->memory_charge = muxMemoryInitParent(budget, &state->child_queue_budget, limits->parent_buffer_limit, credit);
    state->read_stream   = splicestreamCreate(lineGetBufferPool(ls->l), kMuxFrameLength);
    bufferqueueInitEmpty(&state->output.pending);
    state->child_map = mux_child_map_t_init();
    if (generation)
        state->pressure = (mux_pressure_t) {
            .output     = &state->output,
            .generation = ++*generation,
            .wid        = lineGetWID(ls->l),
            .client     = muxToCarrierUpstream(ls),
        };
}

void muxInitCredit(mux_line_t *parent, mux_credit_worker_t *worker, mux_memory_budget_t *budget, unsigned *depth,
                   bool keepalive, bool adaptive)
{
    mux_parent_state_t       *state  = parent->parent_state;
    const mux_limits_t       *limits = state->limits;
    const mux_role_t         *role   = parent->role;
    const mux_credit_config_t config = {
        .worker           = worker,
        .output           = &state->output,
        .memory_budget    = budget->limit ? budget : NULL,
        .stream           = state->read_stream,
        .pressure         = &state->pressure,
        .close_depth      = depth,
        .orientation      = role->orientation,
        .slots            = limits->max_children,
        .child_limit      = limits->child_buffer_limit,
        .resume_threshold = limits->child_buffer_resume_threshold,
        .parent_limit     = limits->parent_buffer_limit,
        .write_limit      = limits->parent_write_limit,
        .keepalive        = keepalive,
        .adaptive_window  = adaptive,
        .open             = role->open,
        .close            = role->close,
        .loss             = role->loss,
        .activity         = role->activity,
        .pong             = role->pong,
        .idle             = role->idle,
    };
    state->credit = muxCreditCreate(parent->t, parent->l, &config);
}

void muxCancelWait(tunnel_feedback_wait_t **wait)
{
    if (*wait)
    {
        tunnelCancelFeedback(*wait);
        memoryFree(*wait);
        *wait = NULL;
    }
}

void muxDestroyLine(mux_line_t *ls, mux_memory_budget_t *budget)
{
    mux_parent_state_t *state = ls->parent_state;
    if (UNLIKELY(ls->deferred_close.line || ls->child_prev || ls->child_next || ls->parent || ls->children_count))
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
    if (UNLIKELY(bufferqueueGetCharge(&ls->pending_child_data) || bufferqueueGetLength(&ls->pending_child_data) ||
                 bufferqueueGetEntryCount(&ls->pending_child_data)))
    {
        LOGF("Mux: destroying a line with retained child data");
        abortProgramNow(1);
    }
    if (state)
    {
        const buffer_budget_cost_t usage = bufferbudgetGetUsage(&state->child_queue_budget);
        if (UNLIKELY(usage.bytes || usage.charge))
        {
            LOGF("Mux: destroying parent with retained child queues (bytes=%zu charge=%zu)", usage.bytes, usage.charge);
            abortProgramNow(1);
        }
        if (state->credit)
            muxCreditDestroy(state->credit);
        muxParentOutputDestroy(&state->output, lineGetBufferPool(ls->l));
        mux_child_map_t_drop(&state->child_map);
        splicestreamDestroy(state->read_stream);
        muxMemoryRelease(budget, state->memory_charge);
        memoryFree(state);
    }
    muxCancelWait(&ls->handoff);
    if (ls->pressure)
        memoryFree(ls->pressure);
    bufferqueueDestroy(&ls->pending_child_data);
    lineZeroState(ls, sizeof(*ls));
}

/* Owner-worker registry. The local reason is membership, not an emitted Pause. */
void muxAddLocalHold(mux_line_t *child)
{
    if (child->child_flow.parent_write_paused)
        return;
    assert(child->parent != NULL && child->close_state == kMuxChildCloseOpen);
    muxHoldAdd(&child->parent->parent_state->local_holds, &child->child_flow);
}

void muxRemoveLocalHold(mux_line_t *child)
{
    if (! child->child_flow.parent_write_paused)
        return;
    assert(child->parent != NULL);
    muxHoldRemove(&child->parent->parent_state->local_holds, &child->child_flow);
}

void muxJoinConnection(mux_line_t *parent, mux_line_t *child)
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
    // A newly joining child owns an empty queue.
    assert(bufferqueueGetEntryCount(&child->pending_child_data) == 0);
    bufferqueueAttachBudget(&child->pending_child_data, &parent->parent_state->child_queue_budget);
    child->parent = parent;

    child->child_next = parent->child_next;
    child->child_prev = NULL;

    if (parent->child_next != NULL)
    {
        parent->child_next->child_prev = child;
    }

    parent->child_next = child;

    parent->children_count++;
    if (parent->parent_state->credit != NULL)
        muxCreditAttach(parent->parent_state->credit,
                        child->connection_id,
                        child->l,
                        &child->child_flow,
                        &child->pending_child_data);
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
    if (parent->parent_state->output.writer == child->l)
        parent->parent_state->output.writer = NULL;
    muxRemoveLocalHold(child);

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

void muxDetachChild(mux_line_t *child, bool reset)
{
    mux_parent_state_t *state = child->parent->parent_state;
    assert(child->pending_child_data.budget == &state->child_queue_budget);
    if (state->credit)
        muxCreditDetach(state->credit, child->connection_id, reset);
    muxCancelWait(&child->handoff);
    muxLeaveConnection(child);
    bufferqueueDestroy(&child->pending_child_data);
}

mux_line_t *muxFindChildByConnectionId(mux_line_t *parent, mux_cid_t cid)
{
    assert(parent != NULL && ! parent->is_child && parent->parent_state != NULL);
    mux_child_map_t_iter found = mux_child_map_t_find(&parent->parent_state->child_map, cid);
    return found.ref == mux_child_map_t_end(&parent->parent_state->child_map).ref ? NULL : found.ref->second;
}

/* The decoder, writer or output pump already pins the parent through
 * pressure fanout. Recheck the association before continuing. */
bool muxPauseChildSource(tunnel_t *t, line_t *parent_l, mux_line_t *child, bool peer_flow, bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = true;
    if (parent_write && child->parent != NULL && child->close_state == kMuxChildCloseOpen)
        muxAddLocalHold(child);
    child->role->sync(t, child);
    return muxOutputParent(t, parent_l) != NULL;
}

bool muxResumeChildSource(tunnel_t *t, line_t *parent_l, mux_line_t *child, bool peer_flow, bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = false;
    if (parent_write)
        muxRemoveLocalHold(child);
    /* Peer Resume may arrive before aggregate fanout reaches this child. */
    if (child->parent != NULL && child->close_state == kMuxChildCloseOpen &&
        child->parent->parent_state->output.sources_throttled)
        muxAddLocalHold(child);
    child->role->sync(t, child);
    return muxOutputParent(t, parent_l) != NULL;
}
