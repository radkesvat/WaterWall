#include "structure.h"

#include "loggers/network_logger.h"

void ptcTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    ptc_lstate_t *ls = lineGetState(l, t);

    if (! ls->read_paused)
    {
        return;
    }

    ls->read_paused = false;

    if (ls->kind == kPtcLineKindTcp)
        ptcAwaitFeedback(ls);
}
