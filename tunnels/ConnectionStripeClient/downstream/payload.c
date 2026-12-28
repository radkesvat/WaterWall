#include "ConnectionStripeClient/structure.h"

input_result_t connectionstripeclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    connectionstripeTransportPayload(t, line, input);
    return kInputReady;
}
