#include "internal.h"

void httpproxyserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    hps_session_t *s                   = lineGetState(l, t);
    s->directions[kHpsUpstream].paused = true;
    hpsRun(s);
}
