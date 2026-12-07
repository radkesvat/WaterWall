#include "internal.h"

void socks5clientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    socks5clientCloseLine(t, l, kSocks5ClientCloseFromPrev);
}
