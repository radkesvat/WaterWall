#include "structure.h"

void udpovertcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpclientLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
