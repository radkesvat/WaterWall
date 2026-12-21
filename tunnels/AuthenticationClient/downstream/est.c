#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    mutexLock(&ts->control_mutex);
    assert(ts->control_line == l);
    discard l;
    if (! ts->connected)
    {
        ts->connected = true;
        if (ts->verbose)
        {
            LOGD("AuthenticationClient: downstream transport established");
        }
    }
    mutexUnlock(&ts->control_mutex);
}
