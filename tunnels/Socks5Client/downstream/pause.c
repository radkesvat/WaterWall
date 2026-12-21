#include "internal.h"

void socks5clientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    socks5clientSetNextPaused(t, l, true);
}
