#include "structure.h"
void obfuscatorclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    /* Packet lines carry no per-connection receive state. */
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
        obfuscatorclientLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
