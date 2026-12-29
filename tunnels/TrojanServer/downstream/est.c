#include "internal.h"
#include "tunnel_dispatch.h"

void trojanserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    const trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanServerPhaseClosing)
        return;

    if (ls->line_kind != kTrojanServerLineKindUdpRemote)
    {
        if (ls->phase != kTrojanServerPhaseUdp)
            tunnelPrevDownstreamEst(t, l);
        return;
    }

    line_t *client_l = ls->client_line;
    if (! client_l || ! tunnelDispatchAdmitCallback(client_l, t))
        return;
    trojanserver_lstate_t *client = lineGetState(client_l, t);
    if (! client->transport_est_sent)
    {
        client->transport_est_sent = true;
        tunnelPrevDownstreamEst(t, client_l);
    }
}
