#include "EnetServer/structure.h"

input_result_t enetserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    enetEndpointCarrierPayload(t, line, buf);
    return kInputReady;
}
