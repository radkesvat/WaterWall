#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelOnStart(tunnel_t *t)
{
    /* Each worker fills its own pool; the counters are owner-worker state. */
    for (wid_t wid = 0; wid < getWorkersCount(); wid++)
    {
        preconnectclientRequestRefillOnWorker(t, wid);
    }
}
