#include "structure.h"

#include "loggers/network_logger.h"

static void openDirectly(tunnel_t *t, line_t *application)
{
    preconnectclientLinestateDestroy(lineGetState(application, t));
    tunnelBypassLine(t, application);
    tunnelNextUpStreamInit(t, application);
}

void preconnectclientTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    /* A pre-opened socket cannot honor a destination pin or retroactively
     * enable the connector's fallback close policy. */
    address_context_t *dest = lineGetDestinationAddressContext(l);
    if (lineIsFallback(l) || addresscontextDestinationIsPinned(dest) ||
        addresscontextSelectTransport(dest, kAddressContextTransportTcp) == 0)
    {
        openDirectly(t, l);
        return;
    }

    preconnectclient_tstate_t      *ts    = tunnelGetState(t);
    const wid_t                     wid   = lineGetWID(l);
    preconnectclient_worker_pool_t *pool  = &ts->workers[wid];
    preconnectclient_spare_t       *spare = pool->ready_head;
    const uint64_t                  now   = spare != NULL ? getHRTimeUs() / 1000U : 0;
    while (spare != NULL && spare->idle_handle->expire_at_ms <= now)
    {
        spare = spare->ready_next;
    }
    const bool skipped_expired = spare != pool->ready_head;

    if (spare == NULL)
    {
        LOGD("PreConnectClient (%s): pool miss, opening application line normally",
             t->node != NULL ? t->node->name : "");
        preconnectclientRefill(t, wid);
        openDirectly(t, l);
    }
    else
    {
        addresscontextSetTransportOffer(dest, kAddressContextTransportTcp);
        preconnectclientTake(spare, l);
    }

    /* Closing a spare can reenter the pool. Publish the association or bypass
     * first, then reacquire the head after each close. */
    if (skipped_expired)
    {
        while (pool->ready_head != NULL && pool->ready_head->idle_handle->expire_at_ms <= getHRTimeUs() / 1000U)
        {
            preconnectclientExpireUnusedSpare(pool->ready_head);
        }
    }
}
