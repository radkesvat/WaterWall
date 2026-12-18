#include "structure.h"

void keepaliveclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveclientLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
