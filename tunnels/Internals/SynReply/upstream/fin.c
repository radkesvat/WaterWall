#include "interface.h"

void synreplyTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), line));
    tunnelBypassLine(t, line);
    tunnelNextUpstreamFinish(t, line);
}
