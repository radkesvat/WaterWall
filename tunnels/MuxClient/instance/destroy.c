#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    muxclient_tstate_t *ts = tunnelGetState(t);

    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        muxReactiveWorkerCheck(&ts->worker_states[wid].reactive);
        const buffer_budget_cost_t pending_loss =
            bufferbudgetGetUsage(&ts->worker_states[wid].pending_loss_queue_budget);
        if (UNLIKELY(ts->worker_states[wid].deferred_closes.head != NULL ||
                     wloopDeferPending(&ts->worker_states[wid].deferred_closes.wakeup) || pending_loss.bytes != 0 ||
                     pending_loss.charge != 0))
        {
            LOGF("MuxClient: destroy observed undelivered child notifications on worker %u", wid);
            abortProgramNow(1);
        }
        if (UNLIKELY(ts->worker_states[wid].owned_parents != NULL || ts->worker_states[wid].selectable_parent != NULL ||
                     ts->worker_states[wid].credit.parents != NULL || ts->worker_states[wid].credit.timer != NULL ||
                     ts->worker_states[wid].credit.due_head != NULL || ts->worker_states[wid].credit.due_tail != NULL ||
                     ts->worker_states[wid].stall_retired_parents != 0 ||
                     ts->worker_states[wid].keepalive_table != NULL))
        {
            LOGF("MuxClient: destroy observed a published parent on worker %u", wid);
            abortProgramNow(1);
        }
        const buffer_budget_cost_t usage = bufferbudgetGetUsage(&ts->worker_states[wid].detached_queue_budget);
        if (UNLIKELY(ts->worker_states[wid].detached_child_count != 0 ||
                     ts->worker_states[wid].blocked_child_count != 0 ||
                     ts->worker_states[wid].blocked_child_charge != 0 || usage.bytes != 0 || usage.charge != 0))
        {
            LOGF("MuxClient: destroy observed detached borrowed children on worker %u", wid);
            abortProgramNow(1);
        }
    }

    for (size_t i = 0; i < (size_t) ts->workers_count * ts->fixed_connections_count; ++i)
    {
        if (UNLIKELY(ts->fixed_parent_lines[i] != NULL))
        {
            LOGF("MuxClient: destroy observed a selected fixed parent");
            abortProgramNow(1);
        }
    }

    if (ts->fixed_parent_lines != NULL)
    {
        memoryFree(ts->fixed_parent_lines);
    }
    muxMemoryCheckEmpty(&ts->memory_budget);
    tunnelDestroy(t);
}
