#include "structure.h"

void sniffrouterTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    sniffrouterLinestateDestroy(l, ls);
    tunnelPrevDownStreamFinish(t, l);
}
