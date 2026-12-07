#include "structure.h"

void softiplimiterTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    assert(softiplimiterPhaseForwards(ls->phase));
    if (! ls->transport_est_sent)
    {
        ls->transport_est_sent = true;
        tunnelPrevDownStreamEst(t, l);
    }
}
