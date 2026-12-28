#include "structure.h"

input_result_t softiplimiterTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    softiplimiterRelay(t, l, input);
    return kInputReady;
}
