#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);

    const bool was_paused = ls->prev_paused;
    ls->prev_paused = false;
    if (ls->split_role == kHttpServerSplitRoleNone)
    {
        if (! h2OutputResume(&ls->h2_output) || ! httpserverRefreshSource(ls))
            tunnelFailLine(t, l);
        return;
    }
    if (ls->split_role == kHttpServerSplitRoleDownload)
    {
        if (was_paused && ls->split_close != kHttpServerSplitCloseFinish && ! ls->fin_sent &&
            ! httpserverAwaitResponseWire(ls))
            tunnelFailLine(t, l);
        return;
    }
    if (ls->next_finished || ls->split_role == kHttpServerSplitRoleUpload ||
        ls->split_role == kHttpServerSplitRoleUnknown)
    {
        return;
    }
    tunnelNextUpstreamResume(t, httpserverUpstreamTargetLine(ls, l));
}
