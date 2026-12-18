#include "structure.h"

#include "loggers/network_logger.h"

void tcplistenerTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    tcplistener_lstate_t *lstate = lineGetState(l, t);

    if (lstate->read_paused && ! wioIsClosed(lstate->io))
    {
        lstate->read_paused = false;
        if (lstate->starting)
            return;
        tcplistenerApplyReadPreference(lstate);
        discard wioRead(lstate->io);
    }
}
