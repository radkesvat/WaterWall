#include "structure.h"

#include "loggers/network_logger.h"

void ctpTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(ctpLineIsPacketLine(t, l)))
    {
        LOGF("ConnectionToPackets: unexpected upstream Resume on the packet line");
        abortProgramNow(1);
        return;
    }

    ctp_lstate_t *ls = lineGetState(l, t);

    if (ls->tunnel == NULL || ! ls->read_paused)
    {
        return;
    }

    ls->read_paused = false;

    if (ls->kind == kCtpLineKindTcp && ls->read_paused_len != 0)
        ctpAwaitFeedback(ls);
}
