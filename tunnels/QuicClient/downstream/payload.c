#include "structure.h"

input_result_t quicclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    quicSubmitCarrier(t, l, buf);
    return kInputReady;
}
