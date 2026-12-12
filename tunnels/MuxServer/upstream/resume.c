#include "structure.h"

void muxserverTunnelUpStreamResume(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t *ts     = tunnelGetState(t);
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) || parent->parent_finishing)
        return;
    parent->parent_state->output.transport_paused = false;
    if (parent->parent_state->credit != NULL)
        muxCreditPump(parent->parent_state->credit);
    else
        muxserverReactiveDrain(t, parent_l);
}
