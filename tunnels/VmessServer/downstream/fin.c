#include "internal.h"

void vmessserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    vmessserverCloseLineFromDownstream(t, l);
}
