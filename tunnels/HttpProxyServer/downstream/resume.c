#include "internal.h"

void httpproxyserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    assert(ls->child);
    if (! s)
        return;
    hpsRetain(s);
    lineRef(l);
    s->directions[kHpsUpstream].paused = false;
    hpsUpdatePressure(s);
    hpsPump(s);
    lineUnref(l);
    hpsRelease(s);
}
