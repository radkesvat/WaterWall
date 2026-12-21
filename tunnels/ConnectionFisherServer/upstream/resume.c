#include "structure.h"

void connectionfisherserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);
    ls->pending_next_pause              = false;
}
