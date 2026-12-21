#include "interface.h"

void synreplyTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), line));
    tunnelBypassLine(t, line);
    tunnelPrevDownstreamFinish(t, line);
}
