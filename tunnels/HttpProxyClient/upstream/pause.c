#include "internal.h"
void httpproxyclientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    assert(! ls->prev_finished);
    if (ls->next_init)
        tunnelNextUpStreamPause(t, l);
}
