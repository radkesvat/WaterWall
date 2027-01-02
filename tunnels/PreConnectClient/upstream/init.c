#include "structure.h"

#include "loggers/network_logger.h"

static void openDirectly(tunnel_t *t, line_t *application)
{
    /* Input submitted during next Init waits for the transparent relay. */
    preconnectclientLinestateInitialize(lineGetState(application, t), NULL);
    tunnelNextUpstreamInit(t, application);
    tunnelMakeTransparent(t, application);
}

void preconnectclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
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
    struct list_node               *node, *next;
    list_for_each_safe(node, next, &pool->ready_spares)
    {
        // Expiry and withdrawal unlink and free the current spare.
        preconnectclient_spare_t *spare = list_entry(node, preconnectclient_spare_t, ready_entry);
        if (spare->idle_handle->expire_at_ms <= getHRTimeUs() / 1000U)
        {
            preconnectclientExpireUnusedSpare(spare);
            continue;
        }
        line_t *carrier = spare->carrier;
        if (! lineCanStartWork(carrier, t))
            continue;
        if (! tunnelCanSend(t, carrier, true))
        {
            preconnectclientCloseSpare(spare, kPreConnectClientCloseWithdrawn);
            continue;
        }
        // An older response or Finish must settle before selection.
        if (tunnelDispatchHasRunnableEntries(carrier) || tunnelPayloadPending(carrier, false) ||
            tunnelPayloadPending(carrier, true))
            continue;
        lineResolveInputTransport(t, l, kAddressContextTransportTcp);
        addresscontextSetTransportOffer(dest, kAddressContextTransportTcp);
        preconnectclientTake(spare, l);
        return;
    }

    LOGD("PreConnectClient (%s): pool miss, opening application line normally", t->node != NULL ? t->node->name : "");
    preconnectclientRefill(t, wid);
    openDirectly(t, l);
}
