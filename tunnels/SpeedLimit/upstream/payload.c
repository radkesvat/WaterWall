#include "structure.h"

void speedlimitTunnelUpstreamPayload(tunnel_t *tunnel, line_t *line, sbuf_t *buffer)
{
    speedlimit_tstate_t *settings = tunnelGetState(tunnel);
    speedlimit_lstate_t *state    = lineGetState(line, tunnel);
    if (line->is_packet_line && state->line == NULL)
    {
        lineReuseBuffer(line, buffer);
        return;
    }
    if (settings->work_mode == kSpeedLimitWorkModeDrop)
    {
        if (speedlimitGrantBytes(tunnel, line, sbufGetLength(buffer), false) == sbufGetLength(buffer))
            speedlimitForwardGranted(tunnel, line, true, buffer);
        else
        {
            speedlimitLogDrop(tunnel, line, sbufGetLength(buffer), true);
            lineReuseBuffer(line, buffer);
        }
        return;
    }
    speedlimitSubmit(&state->up_context, buffer);
}
