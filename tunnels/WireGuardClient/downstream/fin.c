#include "loggers/network_logger.h"
#include "structure.h"

void wireguardclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(t->chain, l)))
    {
        LOGF("WireGuardClient: unexpected downstream Finish on worker packet line %d", workerWIDForLog(lineGetWID(l)));
        abortProgramNow(1);
    }
    wireguardclient_tstate_t *state = tunnelGetState(t);
    assert(currentThreadOwnsWorker(0));
    wireguardclient_carrier_phase_t *phase = lineGetState(l, t);
    if (UNLIKELY(*phase == kCarrierUnused || state->carrier != l))
    {
        LOGF("WireGuardClient: Finish reached a normal line outside its carrier inventory");
        abortProgramNow(1);
    }
}

void wireguardclientRetireCarrier(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard                   reason;
    wireguardclient_tstate_t *state = tunnelGetState(t);
    assert(state->carrier == line);
    tunnelCancelFeedback(&state->feedback);
    state->carrier = NULL;
    state->paused  = false;
    lineZeroState(lineGetState(line, t), sizeof(wireguardclient_carrier_phase_t));
}
