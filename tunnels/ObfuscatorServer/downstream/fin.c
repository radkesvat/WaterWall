#include "structure.h"
void obfuscatorserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    /* Packet lines carry no per-connection receive state. */
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
        obfuscatorserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
