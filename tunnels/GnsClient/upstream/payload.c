#include "GnsClient/structure.h"

input_result_t gnsclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    gnsEndpointApplicationPayload(t, line, buf);
    return kInputReady;
}
