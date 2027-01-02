#include "structure.h"

void junkdatagramsenderTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (junkdatagramsenderFinishPacketLine(t, l))
        tunnelNextUpstreamFinish(t, l);
}
