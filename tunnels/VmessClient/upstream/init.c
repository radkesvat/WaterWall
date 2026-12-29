#include "internal.h"

#include "ProxyClientCommon/destination.h"
#include "loggers/network_logger.h"

void vmessclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    vmessclient_tstate_t *ts     = tunnelGetState(t);
    vmessclient_lstate_t *ls     = lineGetState(l, t);
    address_context_t    *target = lineGetDestinationAddressContext(l);

    vmessclientLinestateInitialize(ls, l);
    ls->tunnel = t;
    /* With local DNS, the prepare hook already applied the target before resolution. */
    if (! ts->dns_policy.resolve && UNLIKELY(! vmessclientApplyTargetContext(t, l)))
    {
        vmessclientSetReason(ls, kVmessClientReasonInvalidTarget);
        tunnelCloseFrom(t, l);
        return;
    }
    assert(target->proto_tcp != target->proto_udp);
    lineResolveInputTransport(t, l, addresscontextGetTransportOffer(target));

    ls->kind = target->proto_udp ? kVmessClientLineKindUdpApplication : kVmessClientLineKindDirect;
    proxyClientCopyTarget(&ls->target_addr, target, ts->dns_policy.resolve);

    if (ts->packetaddr && target->proto_udp && ! vmessclientPacketTarget(&ls->target_addr, &ls->packet_target))
    {
        vmessclientSetReason(ls, kVmessClientReasonPacketAddrNeedsIp);
        tunnelCloseFrom(t, l);
        return;
    }
    vmessclientCountLine(ls);

    if (ls->kind == kVmessClientLineKindUdpApplication)
    {
        vmessclientStartUdpCarrier(t, l, ls);
        return;
    }

    vmessclientStartNext(t, l);
}
