#include "structure.h"

void packetduplicatorTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    const packetduplicator_tstate_t *state = tunnelGetConstState(t);
    for (size_t i = 0; i < state->count; ++i)
        tunnelPacketUpstreamResume(state->branches[i].entry, line);
}
