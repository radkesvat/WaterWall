#include "internal.h"

#include "loggers/network_logger.h"

void vlessclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    vlessclient_tstate_t *ts     = tunnelGetState(t);
    vlessclient_lstate_t *ls     = lineGetState(l, t);
    address_context_t    *target = lineGetDestinationAddressContext(l);

    vlessclientLinestateInitialize(ls, l);
    ls->tunnel = t;

    /* With local DNS, the prepare hook already applied the target before resolution. */
    if (! ts->dns_policy.resolve && UNLIKELY(! vlessclientApplyTargetContext(t, l)))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    assert(target->proto_tcp != target->proto_udp);
    lineResolveInputTransport(t, l, addresscontextGetTransportOffer(target));

    ls->kind = target->proto_udp ? kVlessClientLineKindUdpApplication : kVlessClientLineKindDirect;

    if (ts->verbose)
    {
        LOGD("VlessClient: line init protocol=%s port=%u",
             ls->kind == kVlessClientLineKindDirect ? "tcp" : "udp",
             (unsigned int) target->port);
    }

    if (ls->kind == kVlessClientLineKindUdpApplication)
    {
        vlessclientStartUdpCarrier(t, l, ls);
        return;
    }

    vlessclientStartNext(t, l, l);
}
