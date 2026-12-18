#include "internal.h"

void httpproxyserverTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    if (s->phase == kHpsClosed)
        return;
    hpsRetain(s);
    s->directions[kHpsDownstream].paused = false;
    hpsUpdatePressure(s);
    hpsPump(s);
    hpsRelease(s);
}
