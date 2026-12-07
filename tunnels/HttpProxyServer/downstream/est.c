#include "internal.h"

void httpproxyserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    assert(ls->child);
    if (! s)
        return;
    hpsRetain(s);
    lineRef(l);
    if (! s->child_established)
    {
        s->child_established = true;
        s->connect_at        = 0;
        s->progress_at       = hpsNowMs(s);
    }
    if (! s->established)
    {
        s->established = true;
        tunnelPrevDownStreamEst(t, s->client);
    }
    hpsPump(s);
    lineUnref(l);
    hpsRelease(s);
}
