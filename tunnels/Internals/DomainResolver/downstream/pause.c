#include "structure.h"

void domainresolverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->dns_transport != NULL)
    {
        domainresolverTransportPause(t, l);
        return;
    }
    if (ls->stream)
    {
        tunnelStartupPressure(&ls->startup, t, l, true);
        return;
    }
    ls->next_paused = true;
    domainresolverUpdateSourcePressure(t, l);
}
