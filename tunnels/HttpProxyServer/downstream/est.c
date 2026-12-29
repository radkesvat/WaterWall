#include "internal.h"

void httpproxyserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    hps_session_t *s = lineGetState(l, t);
    if (! s->established)
    {
        s->established = true;
        s->connect_at  = 0;
        s->progress_at = hpsNowMs(s);
    }
    tunnelPrevDownstreamEst(t, l);
}
