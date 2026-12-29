#include "structure.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_startup.h"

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
    if (tunnelSelectAndPublishTransport(t, line, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, line);
        return;
    }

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
