#include "../../Internals/paired_streams.h"
#include "structure.h"
#include "tunnel_dispatch.h"

static void applicationChanged(preconnectclient_spare_t *spare);

/* Only this carrier turn advances the server-first cursor. The application's
 * own delivery and pressure decide when to send the next piece. */
static void deliver(preconnectclient_spare_t *spare)
{
    tunnel_t                 *t           = spare->t;
    line_t                   *carrier     = spare->carrier;
    line_t                   *application = spare->application;
    const bool                closing     = tunnelFinishIsDeferred(t, carrier);
    if (! tunnelDispatchAdmitCallback(application, t) ||
        ! (closing ? tunnelDispatchHasTime(carrier) : tunnelDispatchAdmitCallback(carrier, t)))
        return;

    /* A reader can defer its own EOF to flush an earlier write. Retire
     * the spare's obsolete replies while its admitted uploads drain. */
    if (tunnelOutputSealed(t, application, false))
    {
        preconnectclientCloseSpare(spare, kPreConnectClientCloseFromPrev);
        return;
    }

    if (tunnelDeliveryPending(application, false))
    {
        const bool waiting = tunnelNotifyDelivery(t, application, false, false);
        discard    waiting; // Quiescence or a pending close owns a refused wake.
        return;
    }
    input_t *input = tunnelInput(t, carrier, false);
    if (inputHasItem(input))
    {
        if (! inputLength(input))
        {
            inputDrop(input);
            preconnectclientAwaitDelivery(spare);
            return;
        }
        if (pairedWaitWritable(t, application, false))
            return;
        sbuf_t *piece =
            streamTakeBytes(inputStream(input), min(inputLength(input), (size_t) kTunnelPayloadHandoffBytes));
        if (! piece)
            return;
        if (tunnelSubmitPayload(t, application, false, piece, NULL, NULL) == kTunnelPayloadRefused)
        {
            tunnelFailLine(t, carrier);
            return;
        }
        preconnectclientAwaitDelivery(spare);
        return;
    }
    if (tunnelReceiverPayloadPending(t, carrier, false))
    {
        if (! pairedWaitWritable(t, application, false))
            tunnelHoldPressure(t, carrier, false);
        return;
    }

    if (closing)
    {
        tunnelCompleteFinish(t, carrier);
        return;
    }
    spare->handing_off = false;
    applicationChanged(spare);
}

static void applicationChanged(preconnectclient_spare_t *spare)
{
    tunnel_t *t = spare->t;
    pairedSourcePressure(t, spare->carrier, false, pairedConsumerPaused(t, spare->application, false));
}

static void carrierChanged(preconnectclient_spare_t *spare)
{
    tunnel_t *t = spare->t;
    pairedSourcePressure(t, spare->application, true, pairedConsumerPaused(t, spare->carrier, true));
}

void preconnectclientAwaitDelivery(preconnectclient_spare_t *spare)
{
    /* The carrier can receive Finish while the application still owns
     * an earlier piece. Recheck delivery after the carrier's runnable
     * reactions settle. Parked carrier input depends on this handoff. */
    const bool waiting = tunnelNotifyIdle(spare->t, spare->carrier, false, true);
    discard    waiting;
}

void preconnectclientProgress(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (l == spare->application)
    {
        if (spare->handing_off)
            preconnectclientAwaitDelivery(spare);
        else
            applicationChanged(spare);
        return;
    }
    if (tunnelNotified(t, l, true, kNotifyPressure))
        carrierChanged(spare);
    if (tunnelNotified(t, l, false, kNotifyIdle))
        deliver(spare);
}

void preconnectclientCancelProgress(preconnectclient_spare_t *spare)
{
    if (! spare->application)
        return;
    tunnelCancelNotify(spare->t, spare->application, false, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    tunnelCancelNotify(spare->t, spare->carrier, true, kNotifyPressure);
    tunnelCancelNotify(spare->t, spare->carrier, false, kNotifyIdle);
}

void preconnectclientHandoff(preconnectclient_spare_t *spare, line_t *application)
{
    tunnel_t *t        = spare->t;
    spare->phase       = kPreConnectClientSpareActive;
    spare->application = application;
    preconnectclientLinestateInitialize(lineGetState(application, t), spare);

    tunnelPrevDownstreamEst(t, application);
    carrierChanged(spare);
    if (tunnelInputHasItem(t, spare->carrier, false))
    {
        spare->handing_off = true;
        tunnelHoldInput(t, spare->carrier, false);
        preconnectclientAwaitDelivery(spare);
    }
    else
        applicationChanged(spare);
}
