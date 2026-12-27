#include "internal.h"

void httpproxyserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    hps_session_t *s                     = lineGetState(l, t);
    s->directions[kHpsDownstream].paused = false;
    hpsRun(s);
}
