#include "structure.h"

void obfuscatorclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        tunnelPrevDownstreamFinish(t, l);
        return;
    }
    obfuscatorclient_lstate_t *ls = lineGetState(l, t);
    if (bufferstreamGetLength(&ls->read_stream))
        tunnelFailLine(t, l);
}
