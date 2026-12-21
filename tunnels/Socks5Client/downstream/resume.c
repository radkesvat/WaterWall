#include "internal.h"

void socks5clientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    socks5clientSetNextPaused(t, l, false);
}
