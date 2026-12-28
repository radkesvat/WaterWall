#include "WireGuardServer/structure.h"

void wireguardserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard   context;
    server_t *state = tunnelGetState(t);
    atomicStore(&state->dispatch.open, false);
}

void wireguardserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard   context;
    server_t *state = tunnelGetState(t);
    if (state->ingress_heads != NULL)
        for (ingress_t *ingress = state->ingress_heads[wid]; ingress != NULL; ingress = ingress->next)
        {
            tunnelCancelNotify(t, ingress->line, false, kNotifyPressure | kNotifyGateOpen | kNotifyDelivery);
            wireguardserverDiscardOutput(&ingress->output);
        }
    if (wid != 0)
        return;
    wireguardserverDiscardOutput(&state->packet_output);
    if (state->timer != NULL)
    {
        wtimerDelete(state->timer);
        state->timer = NULL;
    }
    mutexLock(&state->bindings_lock);
    for (binding_t *binding = state->binding_head; binding != NULL; binding = binding->next)
        wireguardserverDiscardPending(binding);
    mutexUnlock(&state->bindings_lock);
}

void wireguardserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard   context;
    server_t *state = tunnelGetState(t);
    while (state->ingress_heads != NULL && state->ingress_heads[wid] != NULL)
    {
        tunnelCloseFrom(t, state->ingress_heads[wid]->line);
    }
}
