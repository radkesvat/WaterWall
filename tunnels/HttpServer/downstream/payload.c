#include "structure.h"

void httpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    const bool           service = ls->line_role == kHttpServerLineService;
    if (service)
    {
        if (ls->wire_line == NULL || ! lineCanStartWork(ls->wire_line, t))
        {
            lineReuseBuffer(l, buf);
            return;
        }
        l  = ls->wire_line;
        ls = lineGetState(l, t);
    }

    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownstreamPayload(t, l, buf);
        return;
    }

    /* The service frame queues all wire callbacks. A direct response
     * holds its own slot until this handler returns. */
    if (! httpserverTransportWriteResponse(t, l, ls, buf))
        httpserverTransportCloseBothDirections(t, l, ls);
}
