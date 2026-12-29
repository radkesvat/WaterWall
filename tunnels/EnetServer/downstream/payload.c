#include "EnetServer/structure.h"

input_result_t enetserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    enetEndpointApplicationPayload(t, line, buf);
    return kInputReady;
}
