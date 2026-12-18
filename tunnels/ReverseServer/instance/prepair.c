#include "structure.h"

#include "Bridge/peer.h"
#include "loggers/network_logger.h"

void reverseserverTunnelOnPrepair(tunnel_t *t)
{
    tunnel_t *peer = bridgeGetPeer(t->next);
    if (peer == NULL || t->next->prev != t || peer->prev == NULL)
    {
        LOGF("ReverseServer: expected a directly adjacent Bridge paired to a user branch");
        startupFailureRecord(1);
    }
}
