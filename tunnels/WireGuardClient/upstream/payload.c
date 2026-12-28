#include "structure.h"

input_result_t wireguardclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    assert(tunnelchainIsWorkerPacketLine(t->chain, l));
    discard l;

    wireguardclient_tstate_t *state = tunnelGetState(t);
    wireguardDispatch(&state->dispatch, 0, t, packet, NULL, wireguardclientSendInner, NULL);
    return kInputReady;
}
