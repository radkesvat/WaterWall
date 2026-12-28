#include "structure.h"

#include "loggers/network_logger.h"

input_result_t junkdatagramsenderTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    if (! ls->publication_open)
    {
        inputDrop(input);
        return kInputReady;
    }
    if (ls->remaining_resend_again_times > 0)
    {
        ls->remaining_resend_again_times--;

        if (! junkdatagramsenderSendJunk(t, l, kJunkDatagramSenderDirectionUpstream))
        {
            inputDrop(input);
            return kInputReady;
        }
    }

    inputForward(input);
    return kInputReady;
}
