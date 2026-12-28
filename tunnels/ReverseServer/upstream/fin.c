#include "structure.h"

void reverseserverTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    const reverseserver_lstate_t *half = lineGetState(line, t);
    if (half->phase == kReverseHalfOpening && half->reverse_line == line)
    {
        tunnelFailLine(t, line);
        return;
    }
    reverseserverFinishHalf(t, line);
}
