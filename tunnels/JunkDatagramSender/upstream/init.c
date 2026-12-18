#include "structure.h"

#include "loggers/network_logger.h"

void junkdatagramsenderTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    if (! junkdatagramsenderSelectTransport(t, l))
    {
        tunnelCloseFrom(t, l, NULL);
        return;
    }

    junkdatagramsender_tstate_t *ts = tunnelGetState(t);
    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    junkdatagramsenderLinestateInitialize(ls, ts);

    tunnelNextUpStreamInit(t, l);
}
