#include "structure.h"

#include "loggers/network_logger.h"

input_result_t ping6serverDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    // Local reverse-direction data becomes a fresh Echo Request toward Ping6Client.
    ping6serverHandleDownstreamPacket(t, l, buf);
    return kInputReady;
}
