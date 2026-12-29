#include "structure.h"

input_result_t realityserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->terminal_closing)
    {
        inputDrop(input);
        return kInputReady;
    }

    if (ls->mode == kRealityServerModeVisitor)
        discard realityserverFlushBufferedToDestination(t, l);
    else
        discard realityserverProcessUpstream(t, l, inputStream(input));
    return kInputReady;
}
