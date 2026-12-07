#include "structure.h"

#include "loggers/network_logger.h"

void headerserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    assert(((const headerserver_lstate_t *) lineGetState(l, t))->phase == kHeaderServerPhaseEstablished);
    tunnelPrevDownStreamPayload(t, l, buf);
}
