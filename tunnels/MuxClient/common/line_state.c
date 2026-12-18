#include "structure.h"

#include "loggers/network_logger.h"

void muxclientLinestateInitialize(tunnel_t *t, muxclient_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id)
{
    wid_t                     wid          = lineGetWID(l);
    muxclient_tstate_t       *ts           = tunnelGetState(t);
    muxclient_parent_state_t *parent_state = NULL;
    if (! is_child)
    {
        parent_state              = memoryAllocateZero(sizeof(*parent_state));
        parent_state->memory_charge = muxMemoryInitParent(&ts->memory_budget,
                                                          &parent_state->child_queue_budget,
                                                          ts->parent_buffer_limit,
                                                          ts->flow_control == kMuxCredit);
        parent_state->read_stream = splicestreamCreate(lineGetBufferPool(l), kMuxFrameLength);
        bufferqueueInitEmpty(&parent_state->output.pending);
        parent_state->child_map = muxclient_child_map_t_init();
    }
    *ls = (muxclient_lstate_t) {.l                    = l,
                                .t                    = t,
                                .parent               = NULL,
                                .child_prev           = NULL,
                                .child_next           = NULL,
                                .pending_child_data   = bufferqueueCreate(kMuxChildBufferQueueCap),
                                .creation_epoch       = is_child ? 0 : wloopNowMonotonicMS(getWorkerLoop(wid)),
                                .connection_id        = connection_id,
                                .close_state          = kMuxClientChildCloseOpen,
                                .children_count       = 0,
                                .parent_state         = parent_state,
                                .is_child             = is_child,
                                .paused               = false,
                                .child_flow           = {0},
                                .flow_paused_sent     = false,
                                .parent_finishing     = false,
                                .open_frame_submitted = ! is_child,
                                .selection_retired    = false};
    if (ts->log_main_line_stats)
    {
        if (! is_child)
            parent_state->pressure = (mux_pressure_t) {
                .output     = &parent_state->output,
                .generation = ++ts->worker_states[wid].pressure_generation,
                .wid        = wid,
                .client     = true,
            };
        else if (ts->flow_control != kMuxCredit)
            ls->pressure = memoryAllocateZero(sizeof(*ls->pressure));
    }
    if (! is_child && ts->flow_control == kMuxCredit)
        parent_state->credit = muxclientCreateCredit(t, ls);
}

void muxclientLinestateDestroy(muxclient_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->startup);
    if (UNLIKELY(ls->deferred_close.line != NULL))
    {
        LOGF("MuxClient: destroying state with a pending child notification");
        abortProgramNow(1);
    }
    if (UNLIKELY(ls->child_flow.parent_write_paused || ls->child_flow.hold_prev || ls->child_flow.hold_next ||
                 (! ls->is_child && ls->parent_state &&
                  (ls->parent_state->local_holds.count || ls->parent_state->local_holds.head ||
                   ls->parent_state->local_holds.tail))))
    {
        LOGF("MuxClient: destroying state with local source holds still linked");
        abortProgramNow(1);
    }
    // Check linked list integrity before destroying
    if (! ls->is_child)
    {
        assert(ls->parent_state == NULL ||
               (ls->parent_state->ping_item == NULL && ls->parent_state->pong_deadline_item == NULL));
        if (ls->parent_state != NULL && ls->parent_state->owned)
        {
            LOGF("MuxClient: destroying a published owned parent");
            abortProgramNow(1);
        }
        // If this is a parent, it should not have any children
        if (ls->children_count != 0)
        {
            LOGF("MuxClient: Trying to destroy parent line state with %u children still attached", ls->children_count);
            abortProgramNow(1);
        }
        if (ls->child_prev != NULL || ls->child_next != NULL)
        {
            LOGF("MuxClient: Trying to destroy parent line state with child links still present");
            abortProgramNow(1);
        }
        if (ls->parent_state == NULL || muxclient_child_map_t_size(&ls->parent_state->child_map) != 0)
        {
            LOGF("MuxClient: Trying to destroy parent line state with a nonempty or absent CID index");
            abortProgramNow(1);
        }
        const buffer_budget_cost_t usage = bufferbudgetGetUsage(&ls->parent_state->child_queue_budget);
        if (UNLIKELY(usage.bytes != 0 || usage.charge != 0))
        {
            LOGF("MuxClient: Trying to destroy parent line state with retained child-queue budget usage");
            abortProgramNow(1);
        }
    }
    else
    {
        // If this is a child, it should not be linked to a parent
        if (ls->parent != NULL)
        {
            LOGF("MuxClient: Trying to destroy child line state while still linked to parent");
            abortProgramNow(1);
        }
        // Child should also not be linked to siblings
        if (ls->child_prev != NULL || ls->child_next != NULL)
        {
            LOGF("MuxClient: Trying to destroy child line state while still linked to siblings");
            abortProgramNow(1);
        }
        if (ls->parent_state != NULL)
        {
            LOGF("MuxClient: child line state unexpectedly owns parent-only state");
            abortProgramNow(1);
        }
        if (bufferqueueGetCharge(&ls->pending_child_data) != 0)
        {
            LOGF("MuxClient: Trying to destroy child line state with %zu retained queue charge",
                 bufferqueueGetCharge(&ls->pending_child_data));
            abortProgramNow(1);
        }
    }

    if (! ls->is_child)
    {
        if (ls->parent_state->credit != NULL)
            muxCreditDestroy(ls->parent_state->credit);
        muxParentOutputDestroy(&ls->parent_state->output, lineGetBufferPool(ls->l));
        muxclient_child_map_t_drop(&ls->parent_state->child_map);
        splicestreamDestroy(ls->parent_state->read_stream);
        muxclient_tstate_t *ts = tunnelGetState(ls->t);
        muxMemoryRelease(&ts->memory_budget, ls->parent_state->memory_charge);
        memoryFree(ls->parent_state);
        ls->parent_state = NULL;
    }
    if (ls->pressure)
        memoryFree(ls->pressure);
    bufferqueueDestroy(&(ls->pending_child_data));
    lineZeroState(ls, sizeof(*ls));
}
