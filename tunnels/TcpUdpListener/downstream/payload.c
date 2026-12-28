#include "structure.h"

input_result_t tcpudplistenerTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    tcpudplistenerValidateSource(l);
    inputForward(input);
    return kInputReady;
}
