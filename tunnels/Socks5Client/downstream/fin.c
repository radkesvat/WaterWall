#include "internal.h"

void socks5clientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    socks5clientCloseLine(t, l, kSocks5ClientCloseFromNext);
}
