#include "structure.h"

bool httpserverRefreshSource(httpserver_lstate_t *ls)
{
    httpserverUpdateRead(ls);
    line_t *service = ls->service_started && ! ls->next_finished ? ls->line : NULL;
    return h2OutputUpdateSource(&ls->h2_output, &ls->h2_data, service, ls->prev_paused || ls->source_paused);
}

/* The wire and service continue the same route, mark, user and transport.
 * Publish acceptance before Init, then relay any still-live download hold.
 * The decoder owns the request tail until this function returns. */
bool httpserverServiceStart(tunnel_t *t, line_t *line)
{
    httpserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->split_role == kHttpServerSplitRoleNone);
    if (ls->service_started)
        return true;
    ls->service_started = true;
    ls->prev_paused     = ls->prev_paused && tunnelCanSend(t, line, false);
    tunnelNextUpstreamInit(t, line);
    return httpserverRefreshSource(ls);
}
