#include "structure.h"

void softiplimiterTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    const softiplimiter_lstate_t *ls = lineGetState(l, t);
    assert(softiplimiterPhaseForwards(ls->phase));
    discard ls;
    tunnelPrevDownStreamPause(t, l);
}
