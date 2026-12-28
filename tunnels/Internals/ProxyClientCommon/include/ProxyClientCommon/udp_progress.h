#pragma once

#include "../../../paired_pressure.h"
#include "tunnel.h"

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

/* The application can accept another decoded batch. Its parser and
 * the remaining wire bytes belong to the carrier. */
static inline void proxyClientApplicationProgress(tunnel_t *t, line_t *application, line_t *carrier)
{
    pairedPressureProgress(t, application, carrier, false);
    if (tunnelNotified(t, application, false, kNotifyCapacity) && tunnelDispatchAdmitCallback(carrier, t) &&
        ! tunnelRequestTurn(t, carrier, false, false))
        tunnelFailLine(t, carrier);
}

static inline bool proxyClientInputPending(tunnel_t *t, line_t *carrier, line_t *application)
{
    return application && (tunnelNotifyPending(t, application, false, kNotifyCapacity) ||
                           tunnelNotifyPending(t, carrier, false, kNotifyTurn));
}
