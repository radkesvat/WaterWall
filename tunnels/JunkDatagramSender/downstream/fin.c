#include "structure.h"

void junkdatagramsenderTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (junkdatagramsenderIsWorkerPacketLine(t, l))
    {
        junkdatagramsenderPacketLineFinish(t, l);
        tunnelPrevDownstreamFinish(t, l);
    }
}
