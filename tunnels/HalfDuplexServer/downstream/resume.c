#include "structure.h"

void halfduplexserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    if (ls->state != kCsService)
        return;
    ls->next_paused = false;
    if (closeDrainIsActive(&ls->close_drain) || ls->startup_active || tunnelFeedbackPending(&ls->startup_feedback))
    {
        halfduplexserverScheduleStartup(t, l);
        return;
    }
    ls->source_paused = false;
    tunnelPrevDownStreamResume(ls->upload_tunnel, ls->upload_line);
}
