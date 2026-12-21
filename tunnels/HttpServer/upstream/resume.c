#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);

    ls->prev_paused = false;
    if (ls->h2_output.waiting)
    {
        /* Transfer the wire hold until the last write's feedback. */
        ls->source_paused = ! ls->next_finished;
        if (! h2OutputWait(&ls->h2_output, l, false, false, httpserverResumeHttp2, ls))
            httpserverTransportCloseBothDirections(t, l, ls);
        return;
    }
    if (ls->next_finished)
    {
        return;
    }

    /* Resume also cancels any pending pre-pair download Pause. */
    if (ls->source_paused)
    {
        if (ls->runtime_proto != kHttpServerRuntimeHttp2 && ! httpserverAwaitResponseWire(ls))
            httpserverTransportCloseBothDirections(t, l, ls);
        return;
    }
    if (ls->split_role == kHttpServerSplitRoleDownload)
    {
        if (ls->split_main_line != NULL)
        {
            tunnelNextUpStreamResume(t, ls->split_main_line);
        }
        return;
    }
    if (ls->split_role == kHttpServerSplitRoleUpload || ls->split_role == kHttpServerSplitRoleUnknown)
    {
        return;
    }
    if (ls->line_role == kHttpServerLineDirect && ls->h1_headers_parsed)
        tunnelUnblockDownstreamPayload(t, l);
    tunnelNextUpStreamResume(t, httpserverUpstreamTargetLine(ls, l));
}
