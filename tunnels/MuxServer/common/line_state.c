#include "structure.h"

#include "loggers/network_logger.h"

void muxserverLinestateInitialize(tunnel_t *t, muxserver_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id)
{
    muxserver_tstate_t       *ts           = tunnelGetState(t);
    muxserver_parent_state_t *parent_state = NULL;
    if (! is_child)
    {
        parent_state              = memoryAllocateZero(sizeof(*parent_state));
        parent_state->memory_charge = muxMemoryInitParent(&ts->memory_budget,
                                                          &parent_state->child_queue_budget,
                                                          ts->parent_buffer_limit,
                                                          ts->flow_control == kMuxCredit);
        parent_state->read_stream = splicestreamCreate(lineGetBufferPool(l), kMuxFrameLength);
        bufferqueueInitEmpty(&parent_state->output.pending);
        parent_state->child_map               = muxserver_child_map_t_init();
        parent_state->rejection_bucket.tokens = kMuxServerRejectedOpenBurst;
    }

    *ls = (muxserver_lstate_t) {.t                          = t,
                                .l                          = l,
                                .parent                     = NULL,
                                .child_prev                 = NULL,
                                .child_next                 = NULL,
                                .detached_prev              = NULL,
                                .detached_next              = NULL,
                                .pending_child_data         = bufferqueueCreate(kMuxChildBufferQueueCap),
                                .connection_id              = connection_id,
                                .close_state                = kMuxServerChildCloseOpen,
                                .children_count             = 0,
                                .parent_state               = parent_state,
                                .child_idle_item            = NULL,
                                .is_child                   = is_child,
                                .paused                     = false,
                                .child_flow                 = {0},
                                .flow_paused_sent           = false,
                                .parent_finishing           = false,
                                .detached_registered        = false,
                                .child_slot_reserved        = false,
                                .child_has_payload_activity = false};

    const wid_t wid = lineGetWID(l);
    if (ts->log_main_line_stats)
    {
        if (! is_child)
            parent_state->pressure = (mux_pressure_t) {
                .output     = &parent_state->output,
                .generation = ++ts->worker_states[wid].pressure_generation,
                .wid        = wid,
                .client     = false,
            };
        else if (ts->flow_control != kMuxCredit)
            ls->pressure = memoryAllocateZero(sizeof(*ls->pressure));
    }
    if (! is_child && ts->flow_control == kMuxCredit)
        parent_state->credit = muxserverCreateCredit(t, ls);
}

void muxserverLinestateDestroy(tunnel_t *t, muxserver_lstate_t *ls)
{
    if (UNLIKELY(ls->child_flow.parent_write_paused || ls->child_flow.hold_prev || ls->child_flow.hold_next ||
                 (! ls->is_child && ls->parent_state &&
                  (ls->parent_state->local_holds.count || ls->parent_state->local_holds.head ||
                   ls->parent_state->local_holds.tail))))
    {
        LOGF("MuxServer: destroying state with local source holds still linked");
        abortProgramNow(1);
    }
    // Check linked list integrity before destroying
    if (! ls->is_child)
    {
        // If this is a parent, it should not have any children
        if (ls->children_count != 0)
        {
            LOGF("MuxServer: Trying to destroy parent line state with %u children still attached", ls->children_count);
            abortProgramNow(1);
        }
        if (ls->child_prev != NULL || ls->child_next != NULL)
        {
            LOGF("MuxServer: Trying to destroy parent line state with child links still present");
            abortProgramNow(1);
        }
        if (ls->parent_state == NULL || muxserver_child_map_t_size(&ls->parent_state->child_map) != 0)
        {
            LOGF("MuxServer: Trying to destroy parent line state with a nonempty or absent CID index");
            abortProgramNow(1);
        }
        const buffer_budget_cost_t retained = bufferbudgetGetUsage(&ls->parent_state->child_queue_budget);
        if (retained.bytes != 0 || retained.charge != 0)
        {
            LOGF("MuxServer: Trying to destroy parent line state with retained child queues "
                 "(bytes=%zu charge=%zu)",
                 retained.bytes,
                 retained.charge);
            abortProgramNow(1);
        }
    }
    else
    {
        if (ls->deferred_close.line != NULL)
        {
            muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, ls->l);
            muxDeferredCloseRemove(&worker_state->deferred_closes, &ls->deferred_close);
        }
        // If this is a child, it should not be linked to a parent
        if (ls->parent != NULL)
        {
            LOGF("MuxServer: Trying to destroy child line state while still linked to parent");
            abortProgramNow(1);
        }
        // Child should also not be linked to siblings
        if (ls->child_prev != NULL || ls->child_next != NULL)
        {
            LOGF("MuxServer: Trying to destroy child line state while still linked to siblings");
            abortProgramNow(1);
        }
        if (ls->detached_registered || ls->detached_prev != NULL || ls->detached_next != NULL)
        {
            LOGF("MuxServer: Trying to destroy child line state while still registered as detached");
            abortProgramNow(1);
        }
        if (ls->parent_state != NULL)
        {
            LOGF("MuxServer: child line state unexpectedly owns parent-only state");
            abortProgramNow(1);
        }
        if (bufferqueueGetCharge(&ls->pending_child_data) != 0 || bufferqueueGetLength(&ls->pending_child_data) != 0 ||
            bufferqueueGetEntryCount(&ls->pending_child_data) != 0)
        {
            LOGF("MuxServer: Trying to destroy child line state with retained queued data");
            abortProgramNow(1);
        }
        if (ls->child_idle_item != NULL)
        {
            muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, ls->l);
            local_idle_item_t        *idle_item    = ls->child_idle_item;
            ls->child_idle_item                    = NULL;
            if (worker_state->child_idle_table == NULL ||
                ! localidletableRemoveIdleItem(worker_state->child_idle_table, idle_item))
            {
                LOGF("MuxServer: child idle item was absent during line-state destruction");
                abortProgramNow(1);
            }
        }
        if (ls->child_slot_reserved)
        {
            ls->child_slot_reserved = false;
            muxserverReleaseLiveChildSlot(tunnelGetState(t));
        }
    }

    if (! ls->is_child)
    {
        if (ls->parent_state->credit != NULL)
            muxCreditDestroy(ls->parent_state->credit);
        muxParentOutputDestroy(&ls->parent_state->output, lineGetBufferPool(ls->l));
        muxserver_child_map_t_drop(&ls->parent_state->child_map);
        splicestreamDestroy(ls->parent_state->read_stream);
        muxserver_tstate_t *ts = tunnelGetState(t);
        muxMemoryRelease(&ts->memory_budget, ls->parent_state->memory_charge);
        memoryFree(ls->parent_state);
        ls->parent_state = NULL;
    }
    if (ls->pressure)
        memoryFree(ls->pressure);
    bufferqueueDestroy(&(ls->pending_child_data));
    lineZeroState(ls, sizeof(*ls));
}
