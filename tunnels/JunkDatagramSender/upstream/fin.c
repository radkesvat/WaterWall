#include "structure.h"

void junkdatagramsenderTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (junkdatagramsenderIsWorkerPacketLine(t, l))
    {
        junkdatagramsenderPacketLineFinish(t, l);
        tunnelNextUpstreamFinish(t, l);
    }
}
