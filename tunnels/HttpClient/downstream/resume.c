#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->line_role == kHttpClientLineCarrier)
        ls->next_paused = false;
    if (ls->h2_output.waiting)
    {
        /* Transfer the wire hold until the last write's feedback. */
        ls->h2_source_paused = ! ls->prev_finished;
        if (! h2OutputWait(&ls->h2_output, l, true, false, httpclientResumeHttp2, ls))
            httpclientTransportCloseBothDirections(t, l, ls);
        return;
    }
    if (ls->prev_finished)
    {
        return;
    }

    if (ls->line_role == kHttpClientLineCarrier)
    {
        if (! ls->h2_source_paused)
            tunnelPrevDownstreamResume(t, ls->application_line);
        return;
    }

    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
    {
        httpclientSplitPressure(t, ls, false);
        return;
    }
    tunnelStartupPressure(&ls->startup, t, l, false);
}
