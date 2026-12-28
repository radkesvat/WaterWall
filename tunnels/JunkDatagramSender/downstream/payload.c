#include "structure.h"

#include "loggers/network_logger.h"

input_result_t junkdatagramsenderTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    if (! ls->publication_open)
    {
        inputDrop(input);
        return kInputReady;
    }
    inputForward(input);
    return kInputReady;
}
