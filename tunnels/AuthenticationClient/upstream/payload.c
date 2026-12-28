#include "structure.h"

#include "loggers/network_logger.h"

input_result_t authenticationclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    discard l;
    inputDrop(input);
    LOGF("AuthenticationClient: UpstreamPayload is disabled");
    abortProgramNow(1);
    return kInputReady;
}
