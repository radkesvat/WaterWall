#include "internal.h"

#include "TrojanCommon/output.h"

/* Each accepted payload is submitted in order, including through Pause.
 * There is no application FIFO or Est gate: the transport owns connecting writes. */
void trojanclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    trojanclient_lstate_t *ls     = lineGetState(l, t);
    const size_t           length = sbufGetLength(buf);
    const bool             udp    = ls->kind == kTrojanClientLineKindUdpApplication;
    assert(ls->kind != kTrojanClientLineKindUdpCarrier);
    if (UNLIKELY(ls->phase == kTrojanClientPhaseClosed || (udp && length > kTrojanMaxUdpBody) ||
                 (! udp && ! ls->request_sent && length == 0)))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    line_t                *next    = udp ? ls->carrier_line : l;
    trojanclient_lstate_t *next_ls = lineGetState(next, t);
    if (! next_ls->request_sent)
    {
        if (UNLIKELY(! trojanclientSendInitialRequest(t, next, next_ls, buf)))
            trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
        else if (! udp)
            tunnelMakeTransparent(t, l, trojanclientCleanup);
        return;
    }

    /* Direct TCP can reenter in the same direction before the outer
     * request submission has returned and handed off its protocol slot. */
    if (udp)
    {
        assert(t->node->required_padding_left >= kTrojanMaxUdpHeaderLen);
        if (UNLIKELY(! trojanWrapUdpPayload(lineGetBufferPool(l), &buf, &next_ls->target_addr)))
        {
            lineReuseBuffer(l, buf);
            trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
            return;
        }
    }
    tunnelNextUpStreamPayload(t, next, buf);
}
