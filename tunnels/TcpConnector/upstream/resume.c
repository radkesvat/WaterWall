#include "structure.h"

void tcpconnectorTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tcpAdapterResumeRead(lineGetState(l, t));
}
