#include "structure.h"

void encryptionserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, true))
        tunnelFailLine(t, l);
}
