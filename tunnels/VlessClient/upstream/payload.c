#include "internal.h"

/* Each accepted payload is submitted in order, including through Pause.
 * There is no application FIFO or Est gate: the transport owns connecting writes. */
void vlessclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessclient_lstate_t *ls     = lineGetState(l, t);
    uint32_t              length = sbufGetLength(buf);
    assert(ls->kind != kVlessClientLineKindUdpCarrier);
    if (UNLIKELY(ls->phase == kVlessClientPhaseClosed ||
                 (ls->kind == kVlessClientLineKindUdpApplication && length > kVlessMaxUdpBody) ||
                 (ls->kind == kVlessClientLineKindDirect && ! ls->request_sent && length == 0)))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    line_t               *next    = ls->kind == kVlessClientLineKindUdpApplication ? ls->carrier_line : l;
    vlessclient_lstate_t *next_ls = lineGetState(next, t);
    if (! next_ls->request_sent)
    {
        if (UNLIKELY(! vlessclientSendInitialRequest(t, next, next_ls, buf)))
            vlessclientCloseLine(t, l, kVlessClientCloseInternal);
        else if (next == l)
            vlessclientTryCompleteTcp(t, l, ls);
        return;
    }
    if (ls->kind == kVlessClientLineKindUdpApplication)
    {
        assert(t->node->required_padding_left >= kVlessUdpHeaderLen);
        buf = vlessPrependUdpHeader(lineGetBufferPool(l), buf);
    }
    tunnelNextUpStreamPayload(t, next, buf);
}
