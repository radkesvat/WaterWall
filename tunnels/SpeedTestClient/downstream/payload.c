#include "structure.h"

#include "loggers/network_logger.h"

input_result_t speedtestclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    speedtestclientProcessIncoming(t, l, input);
    return kInputReady;
}

