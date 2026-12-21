#include "structure.h"

void wireguardclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    wireguardclient_tstate_t *state = tunnelGetState(t);
    assert(currentThreadOwnsWorker(0) && state->carrier == l);
    discard l;
    state->paused = true;
}
