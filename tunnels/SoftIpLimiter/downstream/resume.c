#include "structure.h"

void softiplimiterTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    const softiplimiter_lstate_t *ls = lineGetState(l, t);
    assert(softiplimiterPhaseForwards(ls->phase));
    discard ls;
    tunnelPrevDownStreamResume(t, l);
}
