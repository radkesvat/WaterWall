#include "structure.h"

void tcpudplistenerTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownStreamPayload(t, l, buf);
}
