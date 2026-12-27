#include "APIServer/structure.h"

void apiserverUpstreamFinish(tunnel_t *t, line_t *line)
{
    // A disconnect abandons outstanding replies. A truncated request
    // cannot be completed, even when the remaining body fits the cap.
    const apiserver_lstate_t *ls = lineGetState(line, t);
    if (ls->frame_deadline)
        tunnelFailLine(t, line);
}
