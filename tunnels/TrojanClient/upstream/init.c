#include "internal.h"

#include "loggers/network_logger.h"

void trojanclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    trojanclient_tstate_t *ts     = tunnelGetState(t);
    trojanclient_lstate_t *ls     = lineGetState(l, t);
    address_context_t     *target = lineGetDestinationAddressContext(l);

    trojanclientLinestateInitialize(ls, l);
    ls->tunnel = t;

    /* With local DNS, the prepare hook already applied the target before resolution. */
    if (! ts->dns_policy.resolve && UNLIKELY(! trojanclientApplyTargetContext(t, l)))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    assert(target->proto_tcp != target->proto_udp);
    lineResolveInputTransport(t, l, addresscontextGetTransportOffer(target));

    ls->kind = target->proto_udp ? kTrojanClientLineKindUdpApplication : kTrojanClientLineKindDirect;

    if (ts->verbose)
    {
        LOGD("TrojanClient: line init protocol=%s port=%u",
             ls->kind == kTrojanClientLineKindDirect ? "tcp" : "udp",
             (unsigned int) target->port);
    }

    if (ls->kind == kTrojanClientLineKindUdpApplication)
    {
        trojanclientStartUdpCarrier(t, l, ls);
        return;
    }

    trojanclientStartNext(t, l, l);
}
