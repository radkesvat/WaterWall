#include "internal.h"

void httpproxyserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    hps_session_t *s                   = lineGetState(l, t);
    s->directions[kHpsUpstream].paused = false;
    hpsRun(s);
}
