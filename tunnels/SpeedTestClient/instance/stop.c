#include "structure.h"

void speedtestclientTunnelOnQuiesceRequest(tunnel_t *t)
{
    speedtestclient_tstate_t *state = tunnelGetState(t);
    atomicStoreRelaxed(&state->stopping, true);
}

void speedtestclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));

    speedtestclient_tstate_t *state         = tunnelGetState(t);
    const uint32_t            workers_count = tunnelGetChain(t)->workers_count;

    for (uint32_t stream_id = wid; stream_id < state->connection_count; stream_id += workers_count)
    {
        line_t *l = state->owned_lines[stream_id];
        if (l == NULL)
        {
            continue;
        }

        assert(lineGetWID(l) == wid);
        tunnelCloseFrom(t, l);
    }
}
