#include "structure.h"

input_result_t quicserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    quicSubmitCarrier(t, l, buf);
    return kInputReady;
}
