#include "structure.h"
#include "tunnel_dispatch.h"

/* One spare holds at most 64 KiB / 256 KiB. Any entry fits an empty
 * application direction. Fresh carrier input waits at our own slot. */
static void deliver(void *userdata)
{
    preconnectclient_spare_t *spare       = userdata;
    tunnel_t                 *t           = spare->t;
    line_t                   *carrier     = spare->carrier;
    line_t                   *application = spare->application;
    const bool                closing     = tunnelFinishIsDeferred(t, carrier);
    if (! lineCanStartWork(application, t) || (! closing && ! lineCanStartWork(carrier, t)))
        return;

    /* A reader can defer its own EOF to flush an earlier write. Retire
     * the spare's obsolete replies while its admitted uploads drain. */
    if (tunnelOutputSealed(t, application, false))
    {
        preconnectclientCloseSpare(spare, kPreConnectClientCloseFromPrev);
        return;
    }

    if (bufferqueueGetEntryCount(&spare->pending_payloads))
    {
        if (spare->read_paused)
            return;
        if (tunnelSubmitPayload(t, application, false, bufferqueuePopFront(&spare->pending_payloads), NULL, NULL) ==
            kTunnelPayloadRefused)
        {
            tunnelFailLine(t, carrier);
            return;
        }
        preconnectclientAwaitDelivery(spare);
        return;
    }
    if (tunnelReceiverPayloadPending(t, carrier, false))
    {
        if (! spare->read_paused)
            tunnelUnblockDownstreamPayload(t, carrier);
        return;
    }

    if (closing)
    {
        tunnelCompleteFinish(t, carrier);
        return;
    }
    bufferqueueDestroy(&spare->pending_payloads);
    bufferbudgetAssertEmpty(&spare->pending_budget);
    spare->handing_off = false;
    tunnelUnblockDownstreamPayload(t, carrier);
    if (! spare->read_paused)
        tunnelNextUpstreamResume(t, carrier);
}

void preconnectclientAwaitDelivery(preconnectclient_spare_t *spare)
{
    /* A Finish can arrive before application delivery settles. Keep
     * only this carrier decision eligible for that deferred drain. */
    const bool waiting = tunnelAfterLinkedPayloadFor(
        spare->t, spare->carrier, spare->application, false, true, &spare->delivery, deliver, spare);
    discard waiting; // Quiescence or a pending Abort owns a refused wake.
}

void preconnectclientHandoff(preconnectclient_spare_t *spare, line_t *application)
{
    tunnel_t *t        = spare->t;
    spare->phase       = kPreConnectClientSpareActive;
    spare->application = application;
    preconnectclientLinestateInitialize(lineGetState(application, t), spare);

    tunnelPrevDownstreamEst(t, application);
    if (spare->pending_pause)
    {
        spare->pending_pause = false;
        tunnelPrevDownstreamPause(t, application);
    }

    if (bufferqueueGetEntryCount(&spare->pending_payloads))
    {
        spare->handing_off = true;
        tunnelBlockDownstreamPayload(t, spare->carrier);
        tunnelNextUpstreamPause(t, spare->carrier);
        preconnectclientAwaitDelivery(spare);
    }
}
