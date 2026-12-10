#include "structure.h"

#include "loggers/network_logger.h"

void httpserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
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
        if (ls->split_upload_line != NULL)
            tunnelPrevDownStreamPause(t, ls->split_upload_line);
        return;
    }
    assert(ls->split_role == kHttpServerSplitRoleNone);
    ls->service_read_paused = true;
    tunnelPrevDownStreamPause(t, l);
}
