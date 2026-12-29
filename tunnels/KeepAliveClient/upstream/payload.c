#include "structure.h"

input_result_t keepaliveclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveSendPayload(t, l, input, true);
    return kInputReady;
}
