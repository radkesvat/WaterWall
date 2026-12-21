#include "structure.h"

void muxclientTunnelDownStreamPayload(tunnel_t *t, line_t *parent_l, sbuf_t *buf)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) ||
                 parent->parent_finishing))
    {
        lineReuseBuffer(parent_l, buf);
        return;
    }
    if (parent->parent_state->credit != NULL)
    {
        muxCreditReceive(parent->parent_state->credit, buf);
        return;
    }
    muxReactiveReceive(parent, buf, ts->keepalive);
}
