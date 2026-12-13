#include "structure.h"

#include "loggers/network_logger.h"

void reverseserverTunnelDownStreamInit(tunnel_t *t, line_t *user_line)
{
    address_context_t *destination = lineGetDestinationAddressContext(user_line);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelNextUpStreamFinish(t, user_line);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    reverseserver_lstate_t *user_state = lineGetState(user_line, t);
    reverseserverLinestateInitialize(user_state, user_line, NULL);
    reverseserver_tstate_t       *ts           = tunnelGetState(t);
    reverseserver_worker_state_t *worker_state = &ts->workers[lineGetWID(user_line)];
    reverseserverEnterWaiting(&worker_state->users, user_state);
    if (! lineCallWithRef(user_line, tunnelNextUpStreamEst, t))
        return;
    /* Est can admit payload and complete pairing reentrantly. */
    if (user_state->phase != kReverseHalfWaiting)
        return;
    if (! reverseserverReconcileSource(t, user_line))
        return;
    /* The waiting Pause can itself admit a peer or close this line. */
    if (user_state->phase != kReverseHalfWaiting)
        return;
    reverseserverMatchUser(t, user_line);
}
