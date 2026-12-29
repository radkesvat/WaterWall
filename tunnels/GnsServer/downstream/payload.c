#include "GnsServer/structure.h"

input_result_t gnsserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    gnsEndpointApplicationPayload(t, line, buf);
    return kInputReady;
}
