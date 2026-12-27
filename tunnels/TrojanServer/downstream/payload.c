#include "internal.h"
#include "tunnel_dispatch.h"

#include "TrojanCommon/output.h"

/* Each reply is one admitted handoff to the client line. Neither transport Est nor
 * consumer Pause creates a protocol barrier or an association output backlog. */
void trojanserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(ls->phase == kTrojanServerPhaseClosing))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        line_t                *client_l = ls->client_line;
        if (UNLIKELY(! client_l || ! tunnelDispatchAdmitCallback(client_l, t)))
        {
            lineReuseBuffer(l, buf);
            return;
        }
        assert(t->node->required_padding_left >= kTrojanMaxUdpHeaderLen);
        if (UNLIKELY(! trojanWrapUdpPayload(lineGetBufferPool(l), &buf, lineGetDestinationAddressContext(l))))
        {
            lineReuseBuffer(l, buf);
            tunnelCloseFrom(t, l);
            return;
        }
        tunnelPrevDownstreamPayload(t, client_l, buf);
        return;
    }
    if (ls->phase == kTrojanServerPhaseWaitInitial || trojanserverIsUdp(ls))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    tunnelPrevDownstreamPayload(t, l, buf);
}
