#include "structure.h"

#include "loggers/network_logger.h"

void junkdatagramsenderTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    if (! ls->publication_open)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->remaining_resend_again_times > 0)
    {
        ls->remaining_resend_again_times--;

        if (! junkdatagramsenderSendJunk(t, l, kJunkDatagramSenderDirectionUpstream))
        {
            lineReuseBuffer(l, buf);
            return;
        }
    }

    tunnelNextUpStreamPayload(t, l, buf);
}
