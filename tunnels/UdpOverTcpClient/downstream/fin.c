#include "structure.h"

void udpovertcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpclient_lstate_t *ls = lineGetState(l, t);
    if (spliceframereaderFrameActive(&ls->input) || spliceframereaderLength(&ls->input))
        tunnelFailLine(t, l);
}
