#include "internal.h"

void httpproxyserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    hpsCleanupClient(t, l);
}
