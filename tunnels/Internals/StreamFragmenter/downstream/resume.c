#include "structure.h"

void streamfragmenterTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    const bool                 paused = ls->next_paused;
    ls->next_paused                   = false;
    // Keep an existing hold through the last blocked handoff.
    if (tunnelFeedbackPending(&ls->handoff))
        ls->source_paused = true;
    if (! ls->source_paused)
        tunnelPrevDownstreamResume(t, l);
    if (paused && ls->head && ! ls->waiting_for_est && ! ls->timer)
        streamfragmenterYieldDrain(ls);
}
