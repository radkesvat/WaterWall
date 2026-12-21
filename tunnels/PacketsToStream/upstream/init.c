#include "structure.h"

void packetstostreamTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    packetstostreamOpenOutputLine(t, l);
}
