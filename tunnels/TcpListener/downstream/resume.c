#include "structure.h"

void tcplistenerTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    tcplistener_lstate_t *lstate = lineGetState(l, t);

    if (lstate->read_paused)
    {
        lstate->read_paused = false;
        if (lstate->starting || tunnelFeedbackPending(&lstate->backlog))
            return;
        tcplistenerApplyReadPreference(lstate);
        discard wioRead(lstate->io);
    }
}
