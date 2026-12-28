#include "structure.h"

void encryptionclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, false))
        tunnelFailLine(t, l);
}
