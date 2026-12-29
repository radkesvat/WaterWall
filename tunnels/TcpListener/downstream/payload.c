#include "structure.h"

input_result_t tcplistenerTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tcpAdapterWrite(lineGetState(l, t), buf);
    return kInputReady;
}
