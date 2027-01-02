#include "structure.h"

void junkdatagramsenderTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);
    line_t *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineOptional);
    if (packet_line != NULL)
        junkdatagramsenderLinestateDestroy(lineGetState(packet_line, t));
}
