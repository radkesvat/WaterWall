#include "structure.h"

void udpovertcpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpclientLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
