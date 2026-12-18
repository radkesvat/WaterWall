#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);

    /*
     * A split main line begins at HttpServer and is driven downstream by next,
     * so it cannot legitimately receive an upstream Finish. Transport halves
     * do enter here and are handled by the split lifecycle owner below.
     */
    if (ls->split_role != kHttpServerSplitRoleNone)
    {
        httpserverSplitUpStreamFinish(t, l);
        return;
    }

    if (ls->line_role == kHttpServerLineWire)
    {
        httpserverWireClose(t, l, false);
        return;
    }

    httpserverLinestateDestroy(ls);
    tunnelNextUpStreamFinish(t, l);
}
