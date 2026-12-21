#include "structure.h"

void tcpudplistenerTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownstreamPayload(t, l, buf);
}
