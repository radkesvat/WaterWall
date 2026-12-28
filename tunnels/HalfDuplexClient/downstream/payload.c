#include "structure.h"

input_result_t halfduplexclientTunnelDownstreamPayload(tunnel_t *t, line_t *child, input_t *input)
{
    sbuf_t                  *buf  = inputTake(input);
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, child);
    if (pair->main != NULL && ! pair->ending)
        tunnelPrevDownstreamPayload(t, pair->main, buf);
    else
        lineReuseBuffer(child, buf);
    return kInputReady;
}
