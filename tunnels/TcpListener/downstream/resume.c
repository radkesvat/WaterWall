#include "structure.h"

void tcplistenerTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    tcpAdapterResumeRead(lineGetState(l, t));
}
