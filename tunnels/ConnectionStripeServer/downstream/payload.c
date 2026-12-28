#include "ConnectionStripeServer/structure.h"

input_result_t connectionstripeserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    connectionstripeApplicationPayload(t, line, buf);
    return kInputReady;
}
