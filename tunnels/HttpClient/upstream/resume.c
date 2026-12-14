#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->line_role == kHttpClientLineApplication)
    {
        line_t *carrier = ls->carrier_line;
        if (carrier != NULL)
        {
            httpclient_lstate_t *carrier_ls     = lineGetState(carrier, t);
            carrier_ls->application_read_paused = false;
            tunnelNextUpStreamResume(t, carrier);
        }
        return;
    }

    // Mirror of UpStreamPause: main's prev can read again, so resume the response producer
    // (the download transport).
    if (ls->split_role == kHttpClientSplitRoleMain)
    {
        ls->application_read_paused = false;
        if (ls->split_download_line != NULL)
        {
            tunnelNextUpStreamResume(t, ls->split_download_line);
        }
        return;
    }

    assert(ls->split_role != kHttpClientSplitRoleUpload && ls->split_role != kHttpClientSplitRoleDownload);

    tunnelNextUpStreamResume(t, l);
}
