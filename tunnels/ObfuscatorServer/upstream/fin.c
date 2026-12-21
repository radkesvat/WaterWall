#include "structure.h"
void obfuscatorserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    /* Packet lines carry no per-connection receive state. */
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
        obfuscatorserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
