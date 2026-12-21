#include "structure.h"

void tcplistenerTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    tcplistener_lstate_t *lstate = lineGetState(l, t);

    if (! lstate->read_paused)
    {
        lstate->read_paused = true;
        if (lstate->starting)
            return;
        if (l->watch_eof_while_paused)
            discard wioPauseTcpReadWatchingEOF(lstate->io);
        else
            wioPauseTcpRead(lstate->io);
    }
}
