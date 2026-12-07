#include "structure.h"

void connectionfisherserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    assert(((connectionfisherserver_lstate_t *) lineGetState(l, t))->phase == kConnectionFisherServerPhaseEstablished);
    tunnelPrevDownStreamPayload(t, l, buf);
}
