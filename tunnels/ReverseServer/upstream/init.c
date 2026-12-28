#include "structure.h"
#include "tunnel_flow_advanced.h"

void reverseserverTunnelUpstreamInit(tunnel_t *t, line_t *line)
{
    // Reverse links, including migrated companions, arrive through this
    // node's own PipeTunnel. The user Bridge selects this endpoint directly.
    const bool              user  = ! lineTunnelIsAttached(line, t->prev);
    reverseserver_lstate_t *state = reverseserverLinestateInitialize(t, line, user);
    if (! user && pipeIsCompanion(t, line))
    {
        pipeClaimReservation(t, line);
        state->migrated = true;
    }
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, line);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    if (! user)
    {
        tunnelPrevDownstreamEst(t, line);
        return;
    }

    reverseserver_tstate_t *ts = tunnelGetState(t);
    reverseserverEnterWaiting(&ts->workers[lineGetWID(line)].users, state);
    tunnelPrevDownstreamEst(t, line);
    tunnelHoldPressure(t, line, true);
    reverseserverMatchUser(t, line);
}
