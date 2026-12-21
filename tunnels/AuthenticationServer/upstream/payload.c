#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    authenticationserver_lstate_t *ls = lineGetState(l, t);

    if (ls->reject_further_input)
    {
        lineReuseBuffer(l, buf);
        authenticationserverCloseLine(t, l, ls, "input after rejected authentication");
        return;
    }

    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ts->verbose)
    {
        LOGD("AuthenticationServer: upstream payload bytes=%zu", sbufGetLength(buf));
    }

    bufferstreamPush(&ls->read_stream, buf);
    authenticationserverProcessRequests(t, l, ls);
}
