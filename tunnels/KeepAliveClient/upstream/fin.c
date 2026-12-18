#include "structure.h"

void keepaliveclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveclientLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
