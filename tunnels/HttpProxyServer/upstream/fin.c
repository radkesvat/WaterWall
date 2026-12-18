#include "internal.h"

void httpproxyserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    hpsCleanupClient(t, l);
}
