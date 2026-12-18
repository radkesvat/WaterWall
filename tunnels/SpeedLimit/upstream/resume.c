#include "structure.h"

void speedlimitTunnelUpStreamResume(tunnel_t *tunnel, line_t *line)
{
    speedlimit_lstate_t *state = lineGetState(line, tunnel);
    if (! line->is_packet_line || state->line != NULL)
        trafficshaperSetExternalPause(&state->down, false);
}
