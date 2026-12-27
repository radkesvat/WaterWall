#include "structure.h"

void obfuscatorserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        tunnelNextUpstreamFinish(t, l);
        return;
    }
    obfuscatorserver_lstate_t *ls = lineGetState(l, t);
    if (bufferstreamGetLength(&ls->read_stream))
        tunnelFailLine(t, l);
}
