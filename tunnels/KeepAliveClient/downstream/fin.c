#include "structure.h"

void keepaliveclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (spliceframereaderFrameActive(&ls->input) || spliceframereaderLength(&ls->input))
        tunnelFailLine(t, l);
}
