#include "structure.h"

void quicserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    quicSubmitApplication(t, l, buf);
}
