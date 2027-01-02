#include "structure.h"

void packetduplicatorTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    const packetduplicator_tstate_t *state = tunnelGetConstState(t);
    for (size_t i = 0; i < state->count; ++i)
        tunnelPacketUpstreamPause(state->branches[i].entry, line);
}
