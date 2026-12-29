#include "structure.h"

input_result_t wireguardclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                   *packet = inputTake(input);
    wireguardclient_tstate_t *state = tunnelGetState(t);
    assert(currentThreadOwnsWorker(0) && state->carrier == l);
    if (UNLIKELY(! atomicLoad(&state->dispatch.open)))
    {
        lineReuseBuffer(l, packet);
        return kInputReady;
    }
    wireguardCommonReceiveOnCarrier(&state->engine, packet, state->carrier_id);
    if (state->pending_count != 0)
        wireguardclientWaitForCarrier(state);
    return kInputReady;
}
