#include "RtmpClient/structure.h"

input_result_t rtmpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    rtmpSubmitInput(t, l, input, true);
    return kInputReady;
}
