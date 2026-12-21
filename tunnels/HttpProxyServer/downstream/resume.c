#include "internal.h"

void httpproxyserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    assert(ls->child);
    if (s->child != l || ! hpsIsActive(s))
        return;
    hpsRetain(s);
    s->directions[kHpsUpstream].paused = false;
    hpsUpdatePressure(s);
    hpsPump(s);
    hpsRelease(s);
}
