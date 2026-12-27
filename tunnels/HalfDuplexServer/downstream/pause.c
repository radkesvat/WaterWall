#include "structure.h"

void halfduplexserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    ls->next_paused               = true;
    if (ls->state != kCsService || closeDrainIsActive(&ls->close_drain))
        return;
    assert(ls->upload_line);
    tunnelBlockUpstreamPayload(ls->upload_tunnel, ls->upload_line);
    if ((! ls->startup_active && ! tunnelFeedbackPending(&ls->startup_feedback)) || ! ls->source_paused)
    {
        ls->source_paused = true;
        tunnelPrevDownstreamPause(ls->upload_tunnel, ls->upload_line);
    }
}
