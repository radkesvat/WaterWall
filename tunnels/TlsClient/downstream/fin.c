#include "structure.h"

void tlsclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    tlsclientLinestateDestroy(lineGetState(l, t));
    tunnelPrevDownStreamFinish(t, l);
}
