#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserver_tstate_t *ts = tunnelGetState(t);

    /*
     * A split main line begins at HttpServer and is driven downstream by next,
     * so it cannot legitimately receive an upstream Finish. Transport halves
     * do enter here and are handled by the split lifecycle owner below.
     */
    if (ls->split_role == kHttpServerSplitRoleUnknown || ls->split_role == kHttpServerSplitRoleUpload ||
        ls->split_role == kHttpServerSplitRoleDownload)
    {
        httpserverSplitUpStreamFinish(t, l);
        return;
    }

    if (ls->line_role == kHttpServerLineWire)
    {
        httpserverWireClose(t, l, false);
        return;
    }

    lineRef(l);

    if (ls->next_finished)
    {
        /* The outer final-output frame holds only an allocation reference.
         * It observes the retired slot when this nested close returns. */
        httpserverLinestateDestroy(ls);
        lineUnref(l);
        return;
    }

    ls->prev_finished = true;

    if (ts->websocket_enabled && ls->websocket_active)
    {
        httpserverTransportCloseNextDirection(t, l, ls);
        lineUnref(l);
        return;
    }

    httpserverLinestateDestroy(ls);
    tunnelNextUpStreamFinish(t, l);

    lineUnref(l);
}
