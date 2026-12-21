#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->line_role == kHttpClientLineApplication)
        l = ls->carrier_line;
    else if (ls->split_role == kHttpClientSplitRoleMain)
        l = ls->split_download_line;
    if (l != NULL)
        httpclientReadPressure(t, l, false);
}
