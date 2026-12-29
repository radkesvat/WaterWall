#include "structure.h"

input_result_t packetgeneratorTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    discard l;
    inputDrop(input);
    return kInputReady;
}
