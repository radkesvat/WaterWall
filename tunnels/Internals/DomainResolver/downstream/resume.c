#include "structure.h"

void domainresolverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->dns_transport != NULL)
    {
        domainresolverTransportResume(t, l);
        return;
    }
    ls->next_paused = false;
    // The local hold also covers feedback from the last replayed write.
    if (! domainresolverDrainPending(t, l))
        return;
    discard domainresolverUpdateSourcePressure(t, l);
}
