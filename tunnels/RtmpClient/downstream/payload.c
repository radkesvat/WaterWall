#include "RtmpClient/structure.h"

input_result_t rtmpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    rtmpSubmitInput(t, l, input, false);
    return kInputReady;
}
