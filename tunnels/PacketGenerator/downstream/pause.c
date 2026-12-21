#include "structure.h"

#include "loggers/network_logger.h"

void packetgeneratorTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    packetgenerator_tstate_t *state      = tunnelGetState(t);
    state->workers[lineGetWID(l)].paused = true;
}
