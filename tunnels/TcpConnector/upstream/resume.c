#include "structure.h"

#include "loggers/network_logger.h"

void tcpconnectorTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *lstate = lineGetState(l, t);
    assert(lstate->io != NULL);

    if (lstate->read_paused && ! wioIsClosed(lstate->io))
    {
        lstate->read_paused = false;
        tcpconnectorApplyReadPreference(lstate);
        discard wioRead(lstate->io);
    }
}
