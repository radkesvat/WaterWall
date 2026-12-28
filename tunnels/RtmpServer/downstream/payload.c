#include "RtmpServer/structure.h"

input_result_t rtmpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    rtmpSubmitInput(t, l, input, true);
    return kInputReady;
}
