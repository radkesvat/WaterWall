#include "structure.h"

void testerclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);
    testerclient_tstate_t *ts = tunnelGetState(t);

    if (ts->packet_mode)
    {
        line_t *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineRequired);
        testerclientLinestateDestroy(lineGetState(packet_line, t));
        return;
    }

    testerclient_worker_state_t *slot = &ts->workers[wid];
    if (slot->line == NULL)
    {
        return;
    }

    line_t *l = slot->line;
    assert(lineGetWID(l) == wid);

    tunnelCloseFrom(t, l);
}
