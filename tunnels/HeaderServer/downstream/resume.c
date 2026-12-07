#include "structure.h"

#include "loggers/network_logger.h"

void headerserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    assert(((const headerserver_lstate_t *) lineGetState(l, t))->phase == kHeaderServerPhaseEstablished);
    tunnelPrevDownStreamResume(t, l);
}
