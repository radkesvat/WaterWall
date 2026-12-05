#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    mutexLock(&ts->control_mutex);
    assert(ts->control_line == l);
    const bool should_reconnect = ts->started && ! ts->stopping;
    mutexUnlock(&ts->control_mutex);

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: downstream transport finished; reconnect=%s", boolToTrueFalse(should_reconnect));
    }

    if (should_reconnect)
        authenticationclientRecordFailure(t, kAuthenticationClientFailureTransportClosed, 0);

    authenticationclientCloseControlLine(t, l, false);

    if (LIKELY(should_reconnect))
    {
        authenticationclientScheduleReconnect(t);
    }
}
