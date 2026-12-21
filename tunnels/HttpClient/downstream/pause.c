#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->line_role == kHttpClientLineCarrier)
        ls->next_paused = true;
    if (ls->prev_finished || ls->h2_source_paused)
    {
        return;
    }

    if (ls->line_role == kHttpClientLineCarrier)
    {
        tunnelPrevDownStreamPause(t, ls->application_line);
        return;
    }

    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
    {
        httpclientSplitPressure(t, ls, true);
        return;
    }
    tunnelStartupPressure(&ls->startup, t, l, true);
}
