#include "structure.h"

#include "loggers/network_logger.h"

void reverseserverTunnelUpStreamInit(tunnel_t *t, line_t *reverse_line)
{
    address_context_t *destination = lineGetDestinationAddressContext(reverse_line);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, reverse_line);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    reverseserver_lstate_t *reverse_state = lineGetState(reverse_line, t);

    reverseserverLinestateInitialize(reverse_state, NULL, reverse_line);
    reverse_state->migrated = pipeIsCompanion(t, reverse_line);

    tunnelPrevDownStreamEst(t, reverse_line);
}
