#include "structure.h"

void tlsserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
        return;

    ls->prev_paused = false;
    if (ls->fallback_mode)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }
    if (! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && ls->shaping_output_timer == NULL)
    {
        /* Settle the first renewed batch before releasing this producer. */
        ls->shaping_producer_paused = true;
        if (! tunnelFeedbackPending(&ls->shaping_output.wire_ready))
            tlsserverYieldOutput(ls);
        return;
    }
    if (ls->protected_init_sent && ! ls->shaping_producer_paused)
        tlsserverResumeBackend(t, l, ls);
}
