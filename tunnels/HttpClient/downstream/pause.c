#include "structure.h"

void httpclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (httpclientUsesHttp2(tunnelGetState(t)))
    {
        ls->next_paused = true;
        if (! httpclientRefreshSource(ls))
            tunnelFailLine(t, l);
        return;
    }
    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        httpclientSplitPressure(t, ls, true);
    else if (! ls->prev_finished)
        tunnelStartupPressure(&ls->startup, t, l, true);
}
