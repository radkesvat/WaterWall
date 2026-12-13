#include "structure.h"

void httpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpServerLineService)
    {
        if (ls->wire_line == NULL)
        {
            lineReuseBuffer(l, buf);
            return;
        }
        l  = ls->wire_line;
        ls = lineGetState(l, t);
    }

    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownStreamPayload(t, l, buf);
        return;
    }

    lineRef(l);
    bool ok = true;
    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        httpserverTransportQueueUpgradePayload(t, l, buf, false);
        if (lineIsAlive(l) && ls->line != NULL && ! ls->receive.draining && ! ls->pending_down_draining)
            ok = httpserverTransportFinishCustomUpgrade(t, l, ls);
    }
    else
        ok = httpserverTransportWriteResponse(t, l, ls, buf);

    if (! ok && lineIsAlive(l) && ls->line != NULL)
        httpserverTransportCloseBothDirections(t, l, ls);
    lineUnref(l);
}
