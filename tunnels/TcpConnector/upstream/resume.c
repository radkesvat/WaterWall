#include "structure.h"

void tcpconnectorTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *lstate = lineGetState(l, t);
    assert(lstate->io != NULL);

    if (lstate->read_paused)
    {
        lstate->read_paused = false;
        if (tunnelFeedbackPending(&lstate->backlog))
            return;
        tcpconnectorApplyReadPreference(lstate);
        // Connect completion installs onRecv before starting the first read.
        if (wioIsConnected(lstate->io))
            discard wioRead(lstate->io);
    }
}
