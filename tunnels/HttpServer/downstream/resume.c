#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpServerLineService)
        l = ls->wire_line;
    else if (ls->split_role == kHttpServerSplitRoleMain)
        l = ls->split_upload_line;
    if (l != NULL)
        httpserverReadPressure(t, l, false);
}
