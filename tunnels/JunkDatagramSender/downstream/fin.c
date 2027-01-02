#include "structure.h"

void junkdatagramsenderTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (junkdatagramsenderFinishPacketLine(t, l))
        tunnelPrevDownstreamFinish(t, l);
}
