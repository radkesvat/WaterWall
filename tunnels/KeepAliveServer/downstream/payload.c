#include "structure.h"

input_result_t keepaliveserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveSendPayload(t, l, input, false);
    return kInputReady;
}
