#include "structure.h"
void obfuscatorserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    /* Packet lines carry no per-connection receive state. */
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
        obfuscatorserverLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
