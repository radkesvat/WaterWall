#include "internal.h"

/* CONNECT hands off to the defaults before any queued input can run.
 * UDP backend delivery enters this same tunnel on its own line. */
void trojanserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        trojanserverDeliverDatagram(t, l, ls, buf);
        return;
    }
    if (UNLIKELY(ls->phase == kTrojanServerPhaseClosing))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->branch == kTrojanServerBranchFallback)
    {
        discard trojanserverSendFallbackPayload(t, l, ls, buf);
        return;
    }
    assert(ls->phase == kTrojanServerPhaseWaitInitial || trojanserverIsUdp(ls));
    const size_t length = sbufGetLength(buf);
    if (! ls->first_payload_seen)
    {
        ls->first_payload_seen = true;
        ls->short_password     = length < kTrojanPasswordHexLen;
    }
    if (length == 0 && ! ls->short_password)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (UNLIKELY(! bufferreaderTryPush(&ls->reader, &buf, kTrojanServerMaxWireBytes)))
    {
        lineReuseBuffer(l, buf);
        trojanserverCloseLineBidirectional(t, l);
        return;
    }
    /* A suspended datagram pump cannot drain this input yet. */
    if (wloopDeferPending(&ls->input_wake) || tunnelFeedbackPending(&ls->input_ready))
    {
        assert(trojanserverIsUdp(ls));
        if (! bufferreaderSettle(&ls->reader, kTrojanServerMaxInputCharge))
            trojanserverCloseLineBidirectional(t, l);
        return;
    }
    discard trojanserverPump(t, l);
}
