#pragma once

#include "../../../paired_pressure.h"
#include "tunnel.h"
#include "tunnel_admission.h"

/* This timer and the live association share the carrier pressure signal.
 * If a timer sees a new hold before the carrier turn, refresh the source
 * too, so a release on this same turn can still wake the due header. */
static inline bool proxyClientIdleCarrierReady(tunnel_t *t, line_t *carrier, line_t *application)
{
    if (! tunnelDispatchAdmitCallback(application, t) || ! tunnelCanSend(t, carrier, true))
        return false;
    if (! tunnelConsumerPaused(t, carrier, true))
        return true;
    pairedPressureSync(t, carrier, application, true);
    return false;
}

/* Only the wire slot consumes its cursor. Capacity is observed on the
 * destination application, even if the carrier is finishing a yielded batch. */
static inline void proxyClientResumeUdp(tunnel_t *t, line_t *carrier)
{
    if (tunnelFinishIsDeferred(t, carrier))
    {
        if (tunnelDispatchHasTime(carrier) && ! tunnelRequestTurn(t, carrier, false, true))
            tunnelFailLine(t, carrier);
    }
    else
        tunnelResumeInput(t, carrier, false);
}

static inline void proxyClientApplicationProgress(tunnel_t *t, line_t *application, line_t *carrier)
{
    pairedPressureProgress(t, application, carrier, false);
    if (tunnelNotified(t, application, false, kNotifyCapacity))
        proxyClientResumeUdp(t, carrier);
}

static inline bool proxyClientYieldUdp(tunnel_t *t, line_t *carrier, line_t *application, unsigned burst, bool spent,
                                       bool finishing)
{
    if (tunnelPayloadBatchShouldYield(application, false, burst))
    {
        if (! tunnelNotifyCapacity(t, application, false, false, burst))
            tunnelFailLine(t, carrier);
        return true;
    }
    if (! spent)
        return false;
    if (finishing)
        proxyClientResumeUdp(t, carrier);
    else
        tunnelYieldInput(t, carrier, false);
    return true;
}

/* Once the application is gone, no wire datagram can still reach it.
 * Retire the paired carrier even if it had parked behind that application. */
static inline void proxyClientClosePeer(tunnel_t *t, line_t *peer, bool carrier, line_cleanup_reason_t reason)
{
    if (reason == kLineCleanupAbort)
    {
        tunnelFailLine(t, peer);
        return;
    }
    if (carrier)
        tunnelDiscardInput(t, peer, false);
    if (tunnelFinishIsDeferred(t, peer))
        tunnelCompleteFinish(t, peer);
    else
        tunnelCloseFrom(t, peer);
}
