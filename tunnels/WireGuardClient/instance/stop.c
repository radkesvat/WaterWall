#include "structure.h"

void wireguardclientTunnelOnQuiesceRequest(tunnel_t *t)
{
    wireguardclient_tstate_t *state = tunnelGetState(t);
    atomicStore(&state->dispatch.open, false);
}

void wireguardclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid)
{
    wireguardclient_tstate_t *state = tunnelGetState(t);
    if (wid != 0)
        return;
    wtimerDeleteAndClear(&state->timer);
}

void wireguardclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    wireguardclient_tstate_t *state = tunnelGetState(t);
    if (wid != 0)
        return;
    wireguardclientDiscardPending(state);
    if (state->carrier != NULL)
        tunnelCloseFrom(t, state->carrier);
}
