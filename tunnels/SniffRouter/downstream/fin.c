#include "structure.h"

void sniffrouterTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    sniffrouterCleanup(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
