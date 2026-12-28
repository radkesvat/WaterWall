#include "structure.h"

void obfuscatorserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        tunnelNextUpstreamFinish(t, l);
        return;
    }
    if (tunnelInputHasItem(t, l, true))
        tunnelFailLine(t, l);
}
