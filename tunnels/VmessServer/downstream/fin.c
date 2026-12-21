#include "internal.h"

void vmessserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    vmessserverCloseLineFromDownstream(t, l);
}
