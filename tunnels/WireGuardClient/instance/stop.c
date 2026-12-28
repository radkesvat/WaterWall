#include "structure.h"

void wireguardclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;

    wireguardclient_tstate_t *state = tunnelGetState(t);
    atomicStore(&state->dispatch.open, false);
}

void wireguardclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;

    wireguardclient_tstate_t *state = tunnelGetState(t);
    if (wid != 0)
        return;
    if (state->carrier)
        tunnelCancelNotify(t, state->carrier, true, kNotifyWritable | kNotifyDelivery);
    wtimerDeleteAndClear(&state->timer);
}

void wireguardclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;

    wireguardclient_tstate_t *state = tunnelGetState(t);
    if (wid != 0)
        return;
    wireguardclientDiscardPending(state);
    if (state->carrier != NULL)
        tunnelCloseFrom(t, state->carrier);
}
