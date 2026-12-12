#include "structure.h"

void tlsclientTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
    {
        return;
    }
    tunnelPrevDownStreamEst(t, l);
}
