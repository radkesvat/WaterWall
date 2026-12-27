#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);

    ls->prev_paused = ls->split_role != kHttpServerSplitRoleUpload;
    if (ls->split_role == kHttpServerSplitRoleNone)
    {
        if (! httpserverRefreshSource(ls))
            tunnelFailLine(t, l);
        return;
    }
    if (ls->next_finished || ls->source_paused)
        return;

    /* Before the role or main line is known, remember an outstanding download
     * Pause. Once paired, an immediate relay supersedes any pending replay. */
    if (ls->split_role == kHttpServerSplitRoleDownload)
    {
        if (ls->split_main_line != NULL && ! httpserverAwaitResponseWire(ls))
            tunnelFailLine(t, l);
        return;
    }
    if (ls->split_role == kHttpServerSplitRoleUpload || ls->split_role == kHttpServerSplitRoleUnknown)
    {
        return;
    }
    tunnelNextUpstreamPause(t, httpserverUpstreamTargetLine(ls, l));
}
