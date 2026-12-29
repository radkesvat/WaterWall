#include "WireGuardServer/structure.h"

void wireguardserverTick(wtimer_t *timer)
{
    server_t *state = weventGetUserdata(timer);
    if (! atomicLoad(&state->dispatch.open))
        return;
    wireguardserverRetryOrphanCloses(state);
    wireguardserverReconcile(state, true);
    wireguardCommonLoop(&state->engine);
    wireguardserverServicePending(state);
}

void wireguardserverTunnelOnStart(tunnel_t *t)
{
    server_t *state = tunnelGetState(t);
    state->timer    = wtimerAdd(getWorkerLoop(0), wireguardserverTick, WIREGUARDIF_TIMER_MSECS, INFINITE);
    if (state->timer == NULL)
    {
        startupFailureRecord(1);
        return;
    }
    weventSetUserData(state->timer, state);
}
