#include "structure.h"

#include "loggers/network_logger.h"

input_result_t speedtestserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    speedtestserverProcessIncoming(t, l, input);
    return kInputReady;
}

