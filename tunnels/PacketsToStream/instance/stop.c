#include "structure.h"

void packetstostreamTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);
    line_t                   *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineRequired);
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    discard                   wloopDeferCancel(getWorkerLoop(wid), &ls->recreate_retry);

    packetstostream_tstate_t *ts = tunnelGetState(t);
    if (ts->sensitive_mode)
    {
        wtimerDeleteAndClear(&ts->worker_timers[wid]);
        wtimerDeleteAndClear(&ts->worker_timeout_timers[wid]);
    }
}

void packetstostreamTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);
    line_t                   *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineRequired);
    packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    ls->recreation_queued                 = false;
    if (ls->line != NULL)
        tunnelFailLine(t, ls->line);
    else
        packetstostreamResetOutputLineState(t, packet_line, ls);

    packetstostreamLinestateDestroy(ls);
}
