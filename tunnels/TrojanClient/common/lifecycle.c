#include "internal.h"

static void setLineProtocol(line_t *l, uint8_t protocol)
{
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), protocol);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(l), protocol);
}

void trojanclientTunnelstateDestroy(trojanclient_tstate_t *ts)
{
    assert(ts != NULL);
    dnsPolicyDestroy(&ts->dns_policy);

    addresscontextReset(&ts->target_addr);
    memoryZero(ts->password_hex, sizeof(ts->password_hex));
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void trojanclientStartUdpCarrier(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls)
{
    line_t                *carrier    = lineCreateForTunnel(t, lineGetWID(l));
    trojanclient_lstate_t *carrier_ls = lineGetState(carrier, t);
    trojanclientLinestateInitialize(carrier_ls, carrier);
    carrier_ls->tunnel           = t;
    carrier_ls->kind             = kTrojanClientLineKindUdpCarrier;
    carrier_ls->application_line = l;
    setLineProtocol(carrier, IP_PROTO_TCP);
    ls->carrier_line = carrier;
    trojanclientStartNext(t, carrier, l);
}

/* Every member detaches its peer before handing it to the dispatcher.
 * A queued Finish can win on that peer while older submissions still owe
 * delivery, so keep its storage intact and stop using the detached link. */
void trojanclientCleanup(tunnel_t *t, line_t *l)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    line_t *peer = ls->kind == kTrojanClientLineKindUdpApplication ? ls->carrier_line : ls->application_line;
    if (peer != NULL)
    {
        trojanclient_lstate_t *other = lineGetState(peer, t);
        other->application_line = other->carrier_line = NULL;
        other->phase                                  = kTrojanClientPhaseClosed;
        ls->application_line = ls->carrier_line = NULL;
        tunnelCloseFrom(t, peer, trojanclientCleanup);
    }
    trojanclientLinestateDestroy(ls);
}

void trojanclientCloseLine(tunnel_t *t, line_t *l, trojanclient_close_origin_t origin)
{
    if (origin == kTrojanClientCloseInternal)
    {
        tunnelCloseFrom(t, l, trojanclientCleanup);
        return;
    }

    const trojanclient_lstate_t *ls     = lineGetState(l, t);
    const bool                   direct = ls->kind == kTrojanClientLineKindDirect;
    assert(direct || (ls->kind == kTrojanClientLineKindUdpApplication) == (origin == kTrojanClientCloseFromPrev));
    trojanclientCleanup(t, l);
    if (! direct)
        return;
    if (origin == kTrojanClientCloseFromPrev)
        tunnelNextUpStreamFinish(t, l);
    else
        tunnelPrevDownStreamFinish(t, l);
}
