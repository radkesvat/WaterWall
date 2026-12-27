#include "internal.h"

void httpproxyserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    hps_session_t *s                     = lineGetState(l, t);
    s->directions[kHpsDownstream].paused = true;
    hpsRun(s);
}
