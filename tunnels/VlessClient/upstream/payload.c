#include "../../Internals/proxy_stream.h"
#include "internal.h"
#include "tunnel_dispatch.h"

/* Direct TCP and the independent UDP carrier submit startup bytes as
 * soon as they are valid. No Est or application queue is required. */
input_result_t vlessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    vlessclient_lstate_t *ls     = lineGetState(l, t);
    const bool            udp    = ls->kind == kVlessClientLineKindUdpApplication;
    const size_t          length = inputLength(input);
    assert(ls->kind != kVlessClientLineKindUdpCarrier);
    if (UNLIKELY(ls->phase == kVlessClientPhaseClosed ||
                 (udp && (length > kVlessMaxUdpBody || ! tunnelDispatchAdmitCallback(ls->carrier_line, t))) ||
                 (! udp && ! ls->request_sent && length == 0)))
    {
        inputDrop(input);
        return kInputReady;
    }

    line_t               *next    = udp ? ls->carrier_line : l;
    vlessclient_lstate_t *next_ls = lineGetState(next, t);
    sbuf_t               *buf     = udp ? inputTake(input) : proxyTakeTcpPiece(input);
    if (! buf)
        return kInputReady;
    if (! next_ls->request_sent)
    {
        if (UNLIKELY(! vlessclientSendInitialRequest(t, next, next_ls, buf)))
        {
            if (udp)
                tunnelCloseFrom(t, l);
            else
                tunnelFailLine(t, l);
            return kInputReady;
        }
    }
    else
    {
        if (udp)
        {
            assert(t->node->required_padding_left >= kVlessUdpHeaderLen);
            buf = vlessPrependUdpHeader(lineGetBufferPool(l), buf);
        }
        tunnelNextUpstreamPayload(t, next, buf);
    }
    if (! udp)
    {
        if (inputHasItem(input))
        {
            tunnelYieldInput(t, l, true);
            return kInputBlocked;
        }
        vlessclientTryCompleteTcp(t, l, ls);
    }
    return kInputReady;
}

void vlessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, true))
        proxyFinishTcpPieces(t, l, true);
}
