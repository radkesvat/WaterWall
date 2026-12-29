#include "structure.h"

input_result_t bgp4serverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    bgpDecode(t, l, lineGetState(l, t), input);
    return kInputReady;
}
