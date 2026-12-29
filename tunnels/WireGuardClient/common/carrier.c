#include "loggers/network_logger.h"
#include "structure.h"
#include "tunnel_flow_advanced.h"

void wireguardclientCarrierProgress(tunnel_t *t, line_t *line)
{
    wireguardclient_tstate_t *state = tunnelGetState(t);
    assert(line == state->carrier);
    discard line;
    if (wireguardclientReadyForData(state))
    {
        wireguardclientFlushPending(state);
        wireguardclientStartPendingHandshake(state);
    }
}

void wireguardclientWaitForCarrier(wireguardclient_tstate_t *state)
{
    // During shutdown or abort the FIFO remains owned by the client.
    line_t *line = state->carrier;
    tunnel_t *t    = state->tunnel;
    if (! line || ! tunnelCanSend(t, line, true) ||
        tunnelNotifyPending(t, line, true, kNotifyDelivery | kNotifyWritable))
        return;
    const bool blocked =
        tunnelNeighborPayloadBlocked(t, line, true) || (state->pending_count && tunnelConsumerPaused(t, line, true));
    const bool waiting =
        blocked ? tunnelNotifyWritable(t, line, true, false) : tunnelNotifyDelivery(t, line, true, false);
    discard waiting;
}

/* A payload received on this carrier can immediately generate a protocol
 * response. Only the independent producer must wait for prior feedback.
 * In particular, do not consume keys, retry windows or another FIFO entry
 * while queued carrier work can still change this decision. */
static bool settleCarrier(wireguardclient_tstate_t *state)
{
    line_t *line = state->carrier;
    if (line == NULL || tunnelNotifyPending(state->tunnel, line, true, kNotifyDelivery | kNotifyWritable) ||
        ! atomicLoad(&state->dispatch.open) || ! lineCanStartWork(line, state->tunnel) ||
        ! tunnelCanSend(state->tunnel, line, true))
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
    if (! settleCarrier(state))
        return false;
    if (! tunnelConsumerPaused(state->tunnel, state->carrier, true))
        return true;
    if (state->pending_count)
        wireguardclientWaitForCarrier(state);
    return false;
}

bool wireguardclientCarrierWritable(wireguardclient_tstate_t *state)
{
    if (state->carrier == NULL || ! atomicLoad(&state->dispatch.open) ||
        ! lineCanStartWork(state->carrier, state->tunnel) || ! tunnelCanSend(state->tunnel, state->carrier, true))
        return false;
    const wireguardclient_carrier_phase_t *phase = lineGetState(state->carrier, state->tunnel);
    return *phase == kCarrierOpen && ! tunnelConsumerPaused(state->tunnel, state->carrier, true);
}

static void startCarrier(void *userdata)
{
    wireguardclient_tstate_t *state = userdata;
    tunnelNextUpstreamInit(state->tunnel, state->carrier);
    // Register the readiness wait before any response to Init can run.
    discard settleCarrier(state);
}

line_t *wireguardclientEnsureCarrier(wireguardclient_tstate_t *state)
{
    assert(currentThreadOwnsWorker(0));
    line_t *line = state->carrier;
    if (line)
        return line;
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
    addresscontextCopy(lineGetDestinationAddressContext(line), &state->endpoint);
    // Both the maintenance timer and the force-queued packet job are independent roots.
    if (! tunnelRunRoot(state->tunnel, line, startCarrier, state))
    {
        tunnelCloseFrom(state->tunnel, line);
        return NULL;
    }
    return state->carrier;
}
