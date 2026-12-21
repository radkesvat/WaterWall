#include "structure.h"

void kcpclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (! kcpclientSessionCreate(t, l))
        tunnelCloseFrom(t, l, NULL);
}
