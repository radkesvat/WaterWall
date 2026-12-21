#include "structure.h"

void encryptionclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    encryptionclientLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
