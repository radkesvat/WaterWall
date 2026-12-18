#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->prev_finished)
    {
        return;
    }

    if (ls->line_role == kHttpClientLineCarrier)
    {
        ls->next_paused = true;
        tunnelPrevDownStreamPause(t, ls->application_line);
        return;
    }

    // A pause arriving on the upload transport means its next (the server's upload connection)
    // cannot accept the request body fast enough, so we must slow the body source: main's prev.
    if (ls->split_role == kHttpClientSplitRoleUpload)
    {
        assert(ls->split_main_line != NULL);
        ls->next_paused = true;
        if (! ((httpclient_lstate_t *) lineGetState(ls->split_main_line, t))->split_source_held)
            tunnelPrevDownStreamPause(t, ls->split_main_line);
        return;
    }
    if (ls->split_role == kHttpClientSplitRoleDownload)
    {
        return;
    }
    tunnelPrevDownStreamPause(t, l);
}
