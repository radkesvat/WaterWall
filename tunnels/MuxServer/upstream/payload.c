#include "structure.h"

void muxserverTunnelUpstreamPayload(tunnel_t *t, line_t *parent_l, sbuf_t *buf)
{
    muxserver_tstate_t *ts     = tunnelGetState(t);
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) ||
                 parent->parent_finishing))
    {
        lineReuseBuffer(parent_l, buf);
        return;
    }
    if (parent->parent_state->credit != NULL)
        muxCreditReceive(parent->parent_state->credit, buf);
    else
        muxReactiveReceive(parent, buf, ts->keepalive);
}
