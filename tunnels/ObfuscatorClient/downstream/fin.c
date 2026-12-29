#include "structure.h"

void obfuscatorclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        tunnelPrevDownstreamFinish(t, l);
        return;
    }
    if (tunnelInputHasItem(t, l, false))
        tunnelFailLine(t, l);
}
