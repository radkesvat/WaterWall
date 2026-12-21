#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpServerLineService)
    {
        l = ls->wire_line;
        if (l == NULL)
            return;
        ls = lineGetState(l, t);
    }
    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        if (ls->split_download_line != NULL)
            tunnelPrevDownstreamEst(t, ls->split_download_line);
        return;
    }
    tunnelPrevDownstreamEst(t, l);
}
