#include "structure.h"

input_result_t keepaliveserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveserverConsumeUpstreamFrames(t, l, input);
    return kInputReady;
}
