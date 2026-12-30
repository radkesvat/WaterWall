#include "structure.h"

input_result_t bridgeTunnelPayload(tunnel_t *t, line_t *l, input_t *input)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        inputForwardAcrossPair(input, state->pair_tun);
    }
    else
        inputForward(input);
    return kInputReady;
}
