#include "../../Internals/proxy_stream.h"
#include "internal.h"
#include "tunnel_dispatch.h"

#include "TrojanCommon/output.h"

/* Direct TCP and the independent UDP carrier submit startup bytes as
 * soon as they are valid. No Est or application queue is required. */
input_result_t trojanclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    trojanclient_lstate_t *ls     = lineGetState(l, t);
    const bool             udp    = ls->kind == kTrojanClientLineKindUdpApplication;
    const size_t           length = inputLength(input);
    assert(ls->kind != kTrojanClientLineKindUdpCarrier);
    if (UNLIKELY(ls->phase == kTrojanClientPhaseClosed ||
                 (udp && (length > kTrojanMaxUdpBody || ! tunnelDispatchAdmitCallback(ls->carrier_line, t))) ||
                 (! udp && ! ls->request_sent && length == 0)))
    {
        inputDrop(input);
        return kInputReady;
    }

    line_t                *next    = udp ? ls->carrier_line : l;
    trojanclient_lstate_t *next_ls = lineGetState(next, t);
    sbuf_t                *buf     = udp ? inputTake(input) : proxyTakeTcpPiece(input);
    if (! buf)
        return kInputReady;
    if (! next_ls->request_sent)
    {
        if (UNLIKELY(! trojanclientSendInitialRequest(t, next, next_ls, buf)))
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
            assert(t->node->required_padding_left >= kTrojanMaxUdpHeaderLen);
            if (UNLIKELY(! trojanWrapUdpPayload(lineGetBufferPool(l), &buf, &next_ls->target_addr)))
            {
                lineReuseBuffer(l, buf);
                tunnelCloseFrom(t, l);
                return kInputReady;
            }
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
        tunnelMakeTransparent(t, l);
    }
    return kInputReady;
}

void trojanclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, true))
        proxyFinishTcpPieces(t, l, true);
}
