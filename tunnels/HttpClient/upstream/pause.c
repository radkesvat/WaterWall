#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->line_role == kHttpClientLineApplication)
    {
        line_t *carrier = ls->carrier_line;
        if (carrier != NULL)
        {
            httpclient_lstate_t *carrier_ls     = lineGetState(carrier, t);
            carrier_ls->application_read_paused = true;
            tunnelNextUpStreamPause(t, carrier);
        }
        return;
    }

    // A pause arriving on the main line means main's prev (the real client) cannot read the
    // response fast enough, so we must slow the response producer: the download transport.
    if (ls->split_role == kHttpClientSplitRoleMain)
    {
        /* During upload Init there is no download yet. Once download Init
         * starts, immediate relay supersedes the pending notification. */
        ls->application_read_paused = ls->split_download_line == NULL;
        if (ls->split_download_line != NULL)
        {
            tunnelNextUpStreamPause(t, ls->split_download_line);
        }
        return;
    }

    assert(ls->split_role != kHttpClientSplitRoleUpload && ls->split_role != kHttpClientSplitRoleDownload);

    tunnelNextUpStreamPause(t, l);
}
