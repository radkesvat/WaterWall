#include "structure.h"

#include "loggers/network_logger.h"

void connectionfisherserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);

    assert(ls->phase != kConnectionFisherServerPhaseClosing);
    if (ls->phase != kConnectionFisherServerPhaseEstablished)
    {
        ls->pending_next_pause = true;
        return;
    }

    ls->pending_next_pause = false;
    tunnelNextUpStreamPause(t, l);
}
