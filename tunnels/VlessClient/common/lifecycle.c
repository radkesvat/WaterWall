#include "internal.h"

static void setLineProtocol(line_t *l, uint8_t protocol)
{
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), protocol);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(l), protocol);
}

void vlessclientTunnelstateDestroy(vlessclient_tstate_t *ts)
{
    assert(ts != NULL);
    dnsPolicyDestroy(&ts->dns_policy);

    addresscontextReset(&ts->target_addr);
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void vlessclientStartUdpCarrier(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    line_t               *carrier    = lineCreateForTunnel(t, lineGetWID(l));
    vlessclient_lstate_t *carrier_ls = lineGetState(carrier, t);
    vlessclientLinestateInitialize(carrier_ls, carrier);
    carrier_ls->tunnel           = t;
    carrier_ls->kind             = kVlessClientLineKindUdpCarrier;
    carrier_ls->application_line = l;
    setLineProtocol(carrier, IP_PROTO_TCP);
    ls->carrier_line = carrier;
    vlessclientStartNext(t, carrier, l);
}

/* Every member detaches its peer before handing it to the dispatcher.
 * A queued Finish can win on that peer while older submissions still owe
 * delivery, so keep its storage intact and stop using the detached link. */
void vlessclientCleanup(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    line_t *peer             = ls->kind == kVlessClientLineKindUdpApplication ? ls->carrier_line : ls->application_line;
    if (peer != NULL)
    {
        vlessclient_lstate_t *other = lineGetState(peer, t);
        other->application_line = other->carrier_line = NULL;
        other->phase                                  = kVlessClientPhaseClosed;
        ls->application_line = ls->carrier_line = NULL;
        tunnelCloseFrom(t, peer, vlessclientCleanup);
    }
    vlessclientLinestateDestroy(ls);
}

void vlessclientCloseLine(tunnel_t *t, line_t *l, vlessclient_close_origin_t origin)
{
    if (origin == kVlessClientCloseInternal)
    {
        tunnelCloseFrom(t, l, vlessclientCleanup);
        return;
    }

    const vlessclient_lstate_t *ls     = lineGetState(l, t);
    const bool                  direct = ls->kind == kVlessClientLineKindDirect;
    assert(direct || (ls->kind == kVlessClientLineKindUdpApplication) == (origin == kVlessClientCloseFromPrev));
    vlessclientCleanup(t, l);
    if (! direct)
        return;
    if (origin == kVlessClientCloseFromPrev)
        tunnelNextUpStreamFinish(t, l);
    else
        tunnelPrevDownStreamFinish(t, l);
}
