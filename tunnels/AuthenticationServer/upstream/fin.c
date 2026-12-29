#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    // Complete envelopes were dispatched on arrival. A suffix cannot receive another fragment.
    if (tunnelInputBytes(t, l, true))
        tunnelFailLine(t, l);
}

void authenticationserverReleaseLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    authenticationserver_lstate_t *ls = lineGetState(l, t);

    if (ts->verbose)
    {
        LOGD("AuthenticationServer: releasing authentication line state (abort=%s)",
             boolToTrueFalse(reason == kLineCleanupAbort));
    }

    authenticationserverLinestateDestroy(ls);
}
