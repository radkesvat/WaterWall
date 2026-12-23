#include "structure.h"

void rdpserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpserverIngest(t, l, buf);
}
