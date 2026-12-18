#include "structure.h"

void tcplistenerTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    tcplistener_lstate_t *lstate = lineGetState(l, t);

    if (! lstate->read_paused && ! wioIsClosed(lstate->io))
    {
        lstate->read_paused = true;
        if (lstate->starting)
            return;
        if (l->watch_paused_eof)
            wioPauseTcpReadWatchingEOF(lstate->io);
        else
            wioPauseTcpRead(lstate->io);
    }
}
