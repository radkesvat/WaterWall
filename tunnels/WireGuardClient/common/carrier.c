#include "loggers/network_logger.h"
#include "structure.h"

static void afterCarrierFeedback(void *userdata)
{
    wireguardclient_tstate_t *state = userdata;
    if (wireguardclientReadyForData(state))
    {
        wireguardclientFlushPending(state);
        wireguardclientStartPendingHandshake(state);
    }
}

void wireguardclientWaitForCarrier(wireguardclient_tstate_t *state)
{
    /* Repeated requests share the carrier's decision, even over a yield.
     * On shutdown or abort the FIFO remains owned by the client. */
    if (tunnelFeedbackPending(&state->feedback))
        return;
    line_t    *line = state->carrier;
    if (! line || ! tunnelCanSend(state->tunnel, line, true))
        return;
    const tunnel_decision_kind_t kind =
        tunnelNeighborPayloadBlocked(state->tunnel, line, true) ? kTunnelDecisionWritable : kTunnelDecisionDelivery;
    const bool waiting =
        tunnelDecide(state->tunnel, line, true, kind, false, &state->feedback, afterCarrierFeedback, state);
    discard    waiting;
}

/* A payload received on this carrier can immediately generate a protocol
 * response. Only the independent producer must wait for prior feedback.
 * In particular, do not consume keys, retry windows or another FIFO entry
 * while a queued Init, Pause or Finish can still change this carrier. */
static bool settleCarrier(wireguardclient_tstate_t *state)
{
    line_t *line = state->carrier;
    if (line == NULL || tunnelFeedbackPending(&state->feedback) || ! atomicLoad(&state->dispatch.open) ||
        ! lineCanStartWork(line, state->tunnel) || ! tunnelCanSend(state->tunnel, line, true))
        return false;
    if (! tunnelDispatchCanStartBatch(line) || tunnelPayloadPending(line, true) ||
        tunnelNeighborPayloadBlocked(state->tunnel, line, true))
    {
        wireguardclientWaitForCarrier(state);
        return false;
    }
    wireguardclient_carrier_phase_t *phase = lineGetState(line, state->tunnel);
    assert(*phase != kCarrierUnused);
    *phase = kCarrierOpen;
    return true;
}

bool wireguardclientReadyForData(wireguardclient_tstate_t *state)
{
    return settleCarrier(state) && ! state->paused;
}

bool wireguardclientCarrierWritable(wireguardclient_tstate_t *state)
{
    if (state->carrier == NULL || state->paused || ! atomicLoad(&state->dispatch.open) ||
        ! lineCanStartWork(state->carrier, state->tunnel) || ! tunnelCanSend(state->tunnel, state->carrier, true))
        return false;
    const wireguardclient_carrier_phase_t *phase = lineGetState(state->carrier, state->tunnel);
    return *phase == kCarrierOpen;
}

line_t *wireguardclientEnsureCarrier(wireguardclient_tstate_t *state)
{
    assert(currentThreadOwnsWorker(0));
    line_t *line = state->carrier;
    if (LIKELY(line != NULL))
        return settleCarrier(state) ? line : NULL;
    const uint32_t now = getTickMS();
    if (! atomicLoad(&state->dispatch.open) ||
        (state->attempted && now - state->last_attempt < kCarrierRetryIntervalMs))
        return NULL;
    state->attempted    = true;
    state->last_attempt = now;
    if (UNLIKELY(state->carrier_id == UINT64_MAX))
    {
        LOGF("WireGuardClient: carrier identity exhausted");
        abortProgramNow(1);
    }
    ++state->carrier_id;
    line                                   = lineCreateForTunnel(state->tunnel, 0);
    state->carrier                         = line;
    wireguardclient_carrier_phase_t *phase = lineGetState(line, state->tunnel);
    *phase                                 = kCarrierStarting;
    state->paused                          = false;
    addresscontextCopy(lineGetDestinationAddressContext(line), &state->endpoint);
    if (! lineCallWithRef(line, tunnelNextUpstreamInit, state->tunnel))
        return NULL;
    return state->carrier == line && settleCarrier(state) ? line : NULL;
}
