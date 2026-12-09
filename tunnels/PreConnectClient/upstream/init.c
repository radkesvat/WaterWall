#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    preconnectclient_tstate_t     *ts   = tunnelGetState(t);
    const wid_t                    wid  = lineGetWID(l);
    preconnectclient_thread_box_t *box  = &ts->threadlocal_pool[wid];
    address_context_t             *dest = lineGetDestinationAddressContext(l);

    /* Final payload during drain may cause a late Init. Do not attach a new
     * application to a spare or initialize another transport after closure. */
    if (! wloopNormalDispatchAllowed(getWorkerLoop(wid)))
    {
        tunnelPrevDownStreamFinish(t, l);
        return;
    }

    /* A fixed-target transport can still honor a per-line destination pin.
     * An already-open TCP spare must not override it or an incompatible offer. */
    if (addresscontextDestinationIsPinned(dest) ||
        addresscontextSelectTransport(dest, kAddressContextTransportTcp) == 0)
    {
        tunnelBypassLine(t, l);
        tunnelNextUpStreamInit(t, l);
        return;
    }

    preconnectclient_spare_t *spare = box->ready_head;
    const uint64_t            now   = spare != NULL ? getHRTimeUs() / 1000U : 0;
    while (spare != NULL && spare->idle_handle->expire_at_ms <= now)
    {
        spare = spare->ready_next;
    }
    const bool skipped_expired = spare != box->ready_head;

    if (spare == NULL)
    {
        LOGD("PreConnectClient (%s): pool miss, opening application line normally",
             t->node != NULL ? t->node->name : "");
        preconnectclientRefill(t, wid);
        tunnelBypassLine(t, l);
        tunnelNextUpStreamInit(t, l);
    }
    else
    {
        preconnectclientTake(spare, l);
    }

    /* Closing a spare calls neighbors, possibly affecting other lines. Do it
     * only after the incoming Init has published its association or bypass.
     * Reacquire the FIFO head after each close; no borrowed l/spare survives
     * these callouts. Expiry itself is bounded by the maximum pool size. */
    if (skipped_expired)
    {
        while (box->ready_head != NULL && box->ready_head->idle_handle->expire_at_ms <= getHRTimeUs() / 1000U)
        {
            preconnectclientExpireUnusedSpare(box->ready_head);
        }
    }
}
