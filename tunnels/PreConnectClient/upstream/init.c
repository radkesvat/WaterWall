#include "structure.h"

#include "loggers/network_logger.h"

static void openDirectly(tunnel_t *t, line_t *application)
{
    /* Input submitted during next Init waits for the transparent relay. */
    preconnectclient_lstate_t *ls = lineGetState(application, t);
    *ls                           = (preconnectclient_lstate_t) {.direct = true};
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
    preconnectclient_spare_t       *spare = pool->ready_head;
    while (spare != NULL)
    {
        /* Retire expired heads before the last submission on this line.
         * Carrier close always queues behind its own admitted work. */
        preconnectclient_spare_t *next = spare->ready_next;
        if (spare->idle_handle->expire_at_ms <= getHRTimeUs() / 1000U)
            preconnectclientExpireUnusedSpare(spare);
        else if (lineCanStartWork(spare->carrier, t) && ! tunnelCanSend(t, spare->carrier, true))
            preconnectclientCloseSpare(spare, kPreConnectClientCloseWithdrawn);
        else if (lineCanStartWork(spare->carrier, t) && ! tunnelDispatchHasRunnableEntries(spare->carrier) &&
                 ! tunnelPayloadPending(spare->carrier, false) && ! tunnelPayloadPending(spare->carrier, true))
        {
            addresscontextSetTransportOffer(dest, kAddressContextTransportTcp);
            preconnectclientTake(spare, l);
            return;
        }
        /* An older Pause, response or Finish must settle before selection. */
        spare = next;
    }

    LOGD("PreConnectClient (%s): pool miss, opening application line normally", t->node != NULL ? t->node->name : "");
    preconnectclientRefill(t, wid);
    openDirectly(t, l);
}
