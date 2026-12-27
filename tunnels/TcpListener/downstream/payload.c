#include "structure.h"

void tcplistenerTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tcpAdapterWrite(lineGetState(l, t), buf);
}
