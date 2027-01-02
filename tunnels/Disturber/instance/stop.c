#include "structure.h"

void disturberTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);
    line_t *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineOptional);
    if (packet_line != NULL)
        disturberLinestateDestroy(t, packet_line);
}
