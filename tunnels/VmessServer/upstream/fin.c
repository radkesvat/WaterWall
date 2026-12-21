#include "internal.h"

void vmessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vmessserverCloseLineFromUpstream(t, l);
}
