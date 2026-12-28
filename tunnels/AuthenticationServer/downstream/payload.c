#include "structure.h"

#include "loggers/network_logger.h"

input_result_t authenticationserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    discard l;
    inputDrop(input);
    LOGF("AuthenticationServer: DownstreamPayload is disabled");
    abortProgramNow(1);
    return kInputReady;
}
