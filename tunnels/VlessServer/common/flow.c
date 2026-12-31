#include "internal.h"

void vlessserverForwardResponse(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->response_sent)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }

    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    const bool tcp = ls->phase == kVlessServerPhaseTcp;
    assert(t->node->required_padding_left >= kVlessResponseLen + (tcp ? 0 : kVlessUdpHeaderLen));
    buf = tunnelPrependStreamHeader(t, l, buf, kVlessResponseLen);
    if (UNLIKELY(! buf))
    {
        if (tcp)
            tunnelFailLine(t, l);
        else
            tunnelCloseFrom(t, l);
        return;
    }
    uint8_t *header   = sbufGetMutablePtr(buf);
    header[0]         = kVlessVersion;
    header[1]         = 0;
    ls->response_sent = true;
    tunnelPrevDownstreamPayload(t, l, buf);
}

void vlessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        line_t *client = ls->client_line;
        if (client == NULL || ! tunnelDispatchAdmitCallback(client, t))
            return;
        vlessserver_lstate_t *client_ls = lineGetState(client, t);
        if (! client_ls->transport_est_sent)
        {
            client_ls->transport_est_sent = true;
            tunnelPrevDownstreamEst(t, client);
        }
        return;
    }

    tunnelPrevDownstreamEst(t, l);
}
