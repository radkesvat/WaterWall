#include "structure.h"

input_result_t bridgeTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownstreamPayload(state->pair_tun, l, inputTake(input));
        return kInputReady;
    }
    inputForward(input);
    return kInputReady;
}
