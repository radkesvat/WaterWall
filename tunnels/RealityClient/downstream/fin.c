#include "structure.h"

void realityclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    realityclientLinestateDestroy(lineGetState(l, t));
    tunnelPrevDownStreamFinish(t, l);
}
