#include "structure.h"

#include "loggers/network_logger.h"

input_result_t ping6serverUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    // Wrapped requests from Ping6Client are restored toward Ping6Server's next node.
    ping6serverHandleUpstreamPacket(t, l, buf);
    return kInputReady;
}
