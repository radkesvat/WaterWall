#include "structure.h"

void realityclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    realityclientLinestateDestroy(lineGetState(l, t));
    tunnelNextUpStreamFinish(t, l);
}
