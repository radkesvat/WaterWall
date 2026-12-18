#include "structure.h"

#include "Bridge/peer.h"
#include "loggers/network_logger.h"

void reverseclientTunnelOnPrepair(tunnel_t *t)
{
    reverseclient_tstate_t *ts = tunnelGetState(t);
    ts->destination_entry      = bridgeDestinationEntry(t);
    if (ts->destination_entry == NULL)
    {
        LOGF("ReverseClient: expected a directly adjacent Bridge paired to a destination branch");
        startupFailureRecord(1);
        return;
    }
}
