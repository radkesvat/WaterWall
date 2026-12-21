#include "structure.h"

void encryptionclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    encryptionclientLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
