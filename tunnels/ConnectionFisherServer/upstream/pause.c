#include "structure.h"

void connectionfisherserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);
    ls->pending_next_pause              = true;
}
