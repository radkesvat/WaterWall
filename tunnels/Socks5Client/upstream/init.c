#include "internal.h"

#include "ProxyClientCommon/destination.h"
#include "loggers/network_logger.h"

void socks5clientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    socks5client_tstate_t *ts     = tunnelGetState(t);
    socks5client_lstate_t *ls     = lineGetState(l, t);
    address_context_t     *target = lineGetDestinationAddressContext(l);

    /* With local DNS, the prepare hook already applied the target before resolution. */
    if (! ts->dns_policy.resolve && UNLIKELY(! socks5clientApplyTargetContext(t, l)))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    assert(target->proto_tcp != target->proto_udp);
    lineResolveInputTransport(t, l, addresscontextGetTransportOffer(target));

    socks5clientLinestateInitialize(
        ls, t, l, target->proto_udp ? kSocks5ClientLineKindUdpApplication : kSocks5ClientLineKindDirect);
    proxyClientCopyTarget(&ls->target_addr, target, ts->dns_policy.resolve);

    if (ts->verbose)
    {
        LOGD("Socks5Client: line init protocol=%s port=%u auth=%s",
             target->proto_tcp ? "tcp" : "udp",
             (unsigned int) target->port,
             ts->username != NULL ? "username/password" : "none");
    }

    if (target->proto_udp)
    {
        socks5clientStartUdpAssociation(t, l, ls);
        return;
    }

    tunnelRequireControlInput(t, l, false, true);
    tunnelStartupHold(t, l);
    tunnelNextUpstreamInit(t, l);
    socks5clientSendGreeting(t, l, ls);
}

bool socks5clientDomainResolverPrepare(tunnel_t *resolver, tunnel_t *client, line_t *l, void *user_lstate)
{
    discard resolver;

    discard user_lstate;
    return socks5clientApplyTargetContext(client, l);
}
