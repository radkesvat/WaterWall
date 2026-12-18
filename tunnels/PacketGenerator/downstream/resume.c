#include "structure.h"

#include "loggers/network_logger.h"

void packetgeneratorTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    packetgenerator_tstate_t       *state = tunnelGetState(t);
    packetgenerator_worker_state_t *slot  = &state->workers[lineGetWID(l)];
    if (! slot->paused)
        return;
    slot->paused = false;
    // Startup and the deadline timer already own their next send attempt.
    if (! slot->stopped && slot->line != NULL && slot->timer == NULL &&
        slot->next_packet_index < slot->packet_index_end)
        packetgeneratorWakeWorker(slot);
}
