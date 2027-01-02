#include "structure.h"

void packetduplicatorTunnelUpstreamInit(tunnel_t *t, line_t *line)
{
    const packetduplicator_tstate_t *state = tunnelGetConstState(t);
    for (size_t i = 0; i < state->count; ++i)
        tunnelUpstreamInit(state->branches[i].entry, line);
}
