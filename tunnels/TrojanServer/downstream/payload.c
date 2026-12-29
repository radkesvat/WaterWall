#include "internal.h"
#include "tunnel_dispatch.h"

#include "TrojanCommon/output.h"

/* Each reply is one admitted handoff to the client line. Neither transport Est nor
 * consumer Pause creates a protocol barrier or an association output backlog. */
input_result_t trojanserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    const trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_kind != kTrojanServerLineKindUdpRemote)
    {
        // CONNECT becomes transparent before even a reply submitted during Init can enter.
        if (ls->phase == kTrojanServerPhaseFallback)
            inputForward(input);
        else
            inputDrop(input);
        return kInputReady;
    }

    line_t *client_l = ls->client_line;
    if (! client_l || ! tunnelDispatchAdmitCallback(client_l, t))
    {
        inputDrop(input);
        return kInputReady;
    }
    assert(t->node->required_padding_left >= kTrojanMaxUdpHeaderLen);
    sbuf_t *buf = inputTake(input);
    if (UNLIKELY(! trojanWrapUdpPayload(lineGetBufferPool(l), &buf, lineGetDestinationAddressContext(l))))
    {
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    tunnelPrevDownstreamPayload(t, client_l, buf);
    return kInputReady;
}
