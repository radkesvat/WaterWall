#include "structure.h"

#include "loggers/network_logger.h"

void muxserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    muxserver_tstate_t *ts = tunnelGetState(t);
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        muxReactiveWorkerCheck(&ts->worker_states[wid].reactive);
        muxserver_worker_state_t      *worker_state = &ts->worker_states[wid];
        if (UNLIKELY(worker_state->credit.parents != NULL || worker_state->credit.due_head != NULL ||
                     worker_state->credit.due_tail != NULL || worker_state->credit.timer != NULL))
        {
            LOGF("MuxServer: destroy observed live Credit Mux parents or pending deadlines on worker %u", wid);
            abortProgramNow(1);
        }
        muxserver_detached_registry_t *registry     = &worker_state->detached_registry;
        const buffer_budget_cost_t     retained     = bufferbudgetGetUsage(&registry->queue_budget);
        if (UNLIKELY(registry->head != NULL || registry->count != 0 || retained.bytes != 0 || retained.charge != 0 ||
                     registry->blocked_count != 0 || registry->blocked_charge != 0))
        {
            LOGF("MuxServer: destroy observed a nonempty detached registry on worker %u", wid);
            abortProgramNow(1);
        }
        const buffer_budget_cost_t pending = bufferbudgetGetUsage(&worker_state->pending_close_budget);
        if (UNLIKELY(worker_state->deferred_closes.head != NULL ||
                     wloopDeferPending(&worker_state->deferred_closes.wakeup) || pending.bytes != 0 ||
                     pending.charge != 0))
        {
            LOGF("MuxServer: destroy observed deferred close work on worker %u", wid);
            abortProgramNow(1);
        }
        if (UNLIKELY(worker_state->child_idle_table != NULL))
        {
            LOGF("MuxServer: destroy observed an undestroyed child idle table on worker %u", wid);
            abortProgramNow(1);
        }
    }
    if (UNLIKELY(atomicLoadRelaxed(&ts->live_children_count) != 0))
    {
        LOGF("MuxServer: destroy observed %u live child reservation(s)",
             (unsigned int) atomicLoadRelaxed(&ts->live_children_count));
        abortProgramNow(1);
    }
    muxMemoryCheckEmpty(&ts->memory_budget);
    tunnelDestroy(t);
}
