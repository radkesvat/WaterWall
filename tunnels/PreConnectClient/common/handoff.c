#include "structure.h"

/* One spare holds at most 64 KiB / 256 KiB. Any entry fits an empty
 * application direction. Fresh carrier input waits at our own slot. */
static void deliver(void *userdata)
{
    preconnectclient_spare_t *spare       = userdata;
    tunnel_t                 *t           = spare->t;
    line_t                   *carrier     = spare->carrier;
    line_t                   *application = spare->application;
    if (! lineCanStartWork(application, t) || ! lineCanStartWork(carrier, t))
        return;

    if (bufferqueueGetEntryCount(&spare->pending_payloads))
    {
        if (spare->read_paused)
            return;
        tunnelPrevDownstreamPayload(t, application, bufferqueuePopFront(&spare->pending_payloads));
        preconnectclientAwaitDelivery(spare);
        return;
    }
    if (tunnelReceiverPayloadPending(t, carrier, false))
    {
        if (! spare->read_paused)
            tunnelUnblockDownstreamPayload(t, carrier);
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
    const bool waiting =
        tunnelAfterLinkedPayload(spare->carrier, spare->application, false, &spare->delivery, deliver, spare);
    discard waiting; // Both lines remain in the worker's spare inventory through Stop.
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
