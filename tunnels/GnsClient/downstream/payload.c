#include "GnsClient/structure.h"

input_result_t gnsclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    gnsEndpointCarrierPayload(t, line, buf);
    return kInputReady;
}
