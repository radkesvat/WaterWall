#include "structure.h"

void usercontrollerTunnelOnQuiesceRequest(tunnel_t *t)
{
    usercontroller_tstate_t *ts = tunnelGetState(t);
    atomicStoreExplicit(&ts->shaping_stopping, true, memory_order_release);
}

void usercontrollerTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));

    usercontroller_tstate_t *ts = tunnelGetState(t);
    if (ts->worker_states == NULL || wid >= ts->worker_count)
    {
        return;
    }

    usercontroller_worker_state_t *ws = &ts->worker_states[wid];
    wtimerDeleteAndClear(&ws->sweep_timer);
    for (size_t i = 0; i < ws->line_count; ++i)
    {
        line_t *line = ws->lines[i];
        if (lineIsAlive(line))
            usercontrollerBandwidthQuiesce(usercontrollerGetLineState(t, line));
    }
}

void usercontrollerTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    workerRequireOwner(wid);
    line_t *packet = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineOptional);
    if (packet != NULL)
        usercontrollerLinestateDestroy(t, packet, kLineCleanupNormal);
}
