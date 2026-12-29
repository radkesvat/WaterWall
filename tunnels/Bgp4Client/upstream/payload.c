#include "structure.h"

input_result_t bgp4clientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    bgpEncode(t, l, lineGetState(l, t), inputTake(input));
    return kInputReady;
}
