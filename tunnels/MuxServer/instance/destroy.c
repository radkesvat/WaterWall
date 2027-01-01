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
        muxDetachedCheck(&worker_state->credit.detached);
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
