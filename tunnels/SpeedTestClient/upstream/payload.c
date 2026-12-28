#include "structure.h"

#include "loggers/network_logger.h"

input_result_t speedtestclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    discard l;
    discard input;
    LOGF("SpeedTestClient: upstream Payload is disabled");
    abortProgramNow(1);
    return kInputReady;
}
