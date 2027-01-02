#include "structure.h"

void testerserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);

    line_t *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineRequired);
    testerserverLinestateDestroy(lineGetState(packet_line, t));
}
