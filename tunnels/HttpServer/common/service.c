#include "structure.h"
#include "tunnel_flow_advanced.h"

bool httpserverRefreshSource(httpserver_lstate_t *ls)
{
    httpserverUpdateRead(ls);
    line_t *service = ls->service_started && ! ls->next_finished ? ls->line : NULL;
    return h2OutputUpdateSource(&ls->h2_output, &ls->h2_data, service);
}

/* The wire and service continue the same route, mark, user and transport.
 * Publish acceptance before Init, so its service inherits transport pressure.
 * The decoder owns the request tail until this function returns. */
bool httpserverServiceStart(tunnel_t *t, line_t *line)
{
    httpserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->split_role == kHttpServerSplitRoleNone);
    if (ls->service_started)
        return true;
    ls->service_started = true;
    tunnelNextUpstreamInit(t, line);
    return httpserverRefreshSource(ls);
}
