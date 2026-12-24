#include "structure.h"

void tcpconnectorTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *lstate = lineGetState(l, t);
    assert(lstate->io != NULL);

    if (! lstate->read_paused)
    {
        lstate->read_paused = true;
        if (! tunnelFeedbackPending(&lstate->backlog))
            wioPauseTcpRead(lstate->io);
    }
}
