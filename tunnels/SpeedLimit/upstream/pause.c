#include "structure.h"

void speedlimitTunnelUpstreamPause(tunnel_t *tunnel, line_t *line)
{
    assert(line->is_packet_line);
    speedlimit_lstate_t *state = lineGetState(line, tunnel);
    if (state->line != NULL)
        trafficshaperSetExternalPause(&state->down, true);
}
