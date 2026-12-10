#include "structure.h"

void muxclientTunnelDownStreamResume(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) || parent->parent_finishing)
        return;
    parent->parent_state->output.transport_paused = false;
    muxclientDrainParentOutput(t, parent_l);
}
