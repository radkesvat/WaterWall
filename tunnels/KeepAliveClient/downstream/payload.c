#include "structure.h"

input_result_t keepaliveclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveclientConsumeDownstreamFrames(t, l, input);
    return kInputReady;
}
