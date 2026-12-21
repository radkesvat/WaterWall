#include "structure.h"

void wireguardclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    wireguardclient_tstate_t *state = tunnelGetState(t);
    assert(currentThreadOwnsWorker(0) && state->carrier == l);
    discard l;
    state->paused = false;
    /* Even an empty FIFO can receive fresh demand later in this worker batch. */
    wireguardclientWaitForCarrier(state);
}
