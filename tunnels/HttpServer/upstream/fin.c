#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);

    /*
     * A split main line begins at HttpServer and is driven downstream by next,
     * so it cannot legitimately receive an upstream Finish. Transport halves
     * do enter here and are handled by the split lifecycle owner below.
     */
    if (ls->split_role != kHttpServerSplitRoleNone)
    {
        httpserverSplitUpstreamFinish(t, l);
        return;
    }

    if (ls->line_role == kHttpServerLineWire)
    {
        httpserverWireClose(t, l, false);
        return;
    }

    httpserverLinestateDestroy(ls);
    tunnelNextUpstreamFinish(t, l);
}
