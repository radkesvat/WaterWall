#include "structure.h"

void udpovertcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpserver_lstate_t *ls = lineGetState(l, t);
    if (spliceframereaderFrameActive(&ls->input) || spliceframereaderLength(&ls->input))
        tunnelFailLine(t, l);
}
