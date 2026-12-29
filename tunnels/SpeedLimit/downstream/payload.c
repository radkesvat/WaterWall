#include "structure.h"

input_result_t speedlimitTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    return speedlimitReceive(t, line, input, false);
}
