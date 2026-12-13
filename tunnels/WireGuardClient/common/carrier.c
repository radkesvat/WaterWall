#include "loggers/network_logger.h"
#include "structure.h"

bool wireguardclientCarrierWritable(wireguardclient_tstate_t *state)
{
    if (state->carrier == NULL || state->paused || ! atomicLoad(&state->dispatch.open))
        return false;
    const wireguardclient_carrier_phase_t *phase = lineGetState(state->carrier, state->tunnel);
    return *phase == kCarrierOpen;
}

line_t *wireguardclientEnsureCarrier(wireguardclient_tstate_t *state)
{
    assert(currentThreadOwnsWorker(0));
    line_t *line = state->carrier;
    if (LIKELY(line != NULL))
    {
        const wireguardclient_carrier_phase_t *phase = lineGetState(line, state->tunnel);
        return *phase == kCarrierOpen ? line : NULL;
    }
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
    if (! lineCallWithRef(line, tunnelNextUpStreamInit, state->tunnel))
        return NULL;
    *phase = kCarrierOpen;
    return line;
}
