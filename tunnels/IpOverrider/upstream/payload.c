#include "structure.h"

#include "loggers/network_logger.h"

input_result_t ipoverriderUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ipoverriderApplyUpstreamPayload(t, l, buf);
    return kInputReady;
}
