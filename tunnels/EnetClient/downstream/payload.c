#include "EnetClient/structure.h"

input_result_t enetclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    enetEndpointCarrierPayload(t, line, buf);
    return kInputReady;
}
