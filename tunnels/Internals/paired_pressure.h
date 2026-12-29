#pragma once

#include "line.h"
#include "paired_streams.h"

/* There is one association, already recorded by the protocol. The
 * destination's current pressure is the source's only local hold. */
static inline void pairedPressureSync(tunnel_t *t, line_t *destination, line_t *source, bool upstream)
{
    pairedSourcePressure(t, source, upstream, pairedConsumerPaused(t, destination, upstream));
}

static inline void pairedPressureStart(tunnel_t *t, line_t *application, line_t *carrier)
{
    assert(application != carrier && lineGetWID(application) == lineGetWID(carrier));
    pairedPressureSync(t, carrier, application, true);
    pairedPressureSync(t, application, carrier, false);
}

static inline void pairedPressureProgress(tunnel_t *t, line_t *destination, line_t *source, bool upstream)
{
    if (tunnelNotified(t, destination, upstream, kNotifyPressure))
        pairedPressureSync(t, destination, source, upstream);
}

static inline void pairedPressureStop(tunnel_t *t, line_t *application, line_t *carrier)
{
    tunnelCancelNotify(t, application, false, kNotifyPressure);
    tunnelCancelNotify(t, carrier, true, kNotifyPressure);
}
