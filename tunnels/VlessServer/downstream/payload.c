#include "../../Internals/proxy_stream.h"
#include "internal.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

input_result_t vlessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessServerPhaseTcp)
    {
        sbuf_t *piece = proxyTakeTcpPiece(input);
        if (! piece)
            return kInputReady;
        vlessserverForwardResponse(t, l, piece);
        if (inputHasItem(input))
        {
            tunnelYieldInput(t, l, false);
            return kInputBlocked;
        }
        if (ls->response_sent)
            tunnelMakeTransparent(t, l);
        return kInputReady;
    }

    sbuf_t *buf = inputTake(input);

    if (UNLIKELY(ls->phase == kVlessServerPhaseClosing))
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        line_t *client_l = ls->client_line;

        if (UNLIKELY(client_l == NULL || ! tunnelDispatchAdmitCallback(client_l, t)))
        {
            lineReuseBuffer(l, buf);
            tunnelCloseFrom(t, l);
            return kInputReady;
        }

        if (UNLIKELY(sbufGetLength(buf) > kVlessMaxUdpBody))
        {
            lineReuseBuffer(l, buf);
            return kInputReady;
        }

        assert(t->node->required_padding_left >= kVlessUdpHeaderLen);
        buf = vlessPrependUdpHeader(lineGetBufferPool(l), buf);
        vlessserverForwardResponse(t, client_l, buf);
        return kInputReady;
    }

    if (ls->phase == kVlessServerPhaseUdp)
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    if (ls->phase == kVlessServerPhaseFallback)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return kInputReady;
    }
    vlessserverForwardResponse(t, l, buf);
    return kInputReady;
}

void vlessserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, false))
        proxyFinishTcpPieces(t, l, false);
}
