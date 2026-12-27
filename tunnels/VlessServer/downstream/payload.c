#include "internal.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

void vlessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVlessServerPhaseClosing))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        line_t *client_l = ls->client_line;

        if (UNLIKELY(client_l == NULL || ! tunnelDispatchAdmitCallback(client_l, t)))
        {
            lineReuseBuffer(l, buf);
            tunnelCloseFrom(t, l);
            return;
        }

        if (UNLIKELY(sbufGetLength(buf) > kVlessMaxUdpBody))
        {
            lineReuseBuffer(l, buf);
            return;
        }

        assert(t->node->required_padding_left >= kVlessUdpHeaderLen);
        buf = vlessPrependUdpHeader(lineGetBufferPool(l), buf);
        vlessserverForwardResponse(t, client_l, buf);
        return;
    }

    if (ls->phase == kVlessServerPhaseUdp)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->phase == kVlessServerPhaseFallback)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }
    vlessserverForwardResponse(t, l, buf);
}
