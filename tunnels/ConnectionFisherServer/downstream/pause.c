#include "structure.h"

#include "loggers/network_logger.h"

void connectionfisherserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    assert(((connectionfisherserver_lstate_t *) lineGetState(l, t))->phase == kConnectionFisherServerPhaseEstablished);
    tunnelPrevDownStreamPause(t, l);
}
