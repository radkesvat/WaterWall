#include "structure.h"

void packetduplicatorTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    const packetduplicator_tstate_t *state = tunnelGetConstState(t);
    for (size_t i = 0; i < state->count; ++i)
        tunnelUpstreamFinish(state->branches[i].entry, line);
}
