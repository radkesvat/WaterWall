#include "ProxyClientCommon/udp_progress.h"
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
    *carrier_ls =
        (vlessclient_lstate_t) {.line = carrier, .peer = l, .kind = kVlessClientLineKindUdpCarrier, .tunnel = t};
    setLineProtocol(carrier, IP_PROTO_TCP);
    ls->peer = carrier;
    vlessclientStartNext(t, carrier, l);
    if (lineCanStartWork(carrier, t))
        pairedPressureStart(t, l, carrier);
}

/* Every member detaches its peer before handing it to the dispatcher.
 * A queued Finish can win on that peer while older submissions still owe
 * delivery, so keep its storage intact and stop using the detached link. */
void vlessclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    line_t               *peer = ls->peer;
    if (peer != NULL)
    {
        vlessclient_lstate_t *other = lineGetState(peer, t);
        const bool            app   = ls->kind == kVlessClientLineKindUdpApplication;
        assert(other->peer == l);
        pairedPressureStop(t, app ? l : peer, app ? peer : l);
        other->peer = NULL;
        ls->peer    = NULL;
        proxyClientClosePeer(t, peer, app, reason);
    }
    vlessclientLinestateDestroy(ls);
}
