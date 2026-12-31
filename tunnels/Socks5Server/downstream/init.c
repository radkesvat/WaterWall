#include "internal.h"

void socks5serverTunnelDownstreamInit(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Init");
    discard t;
}
