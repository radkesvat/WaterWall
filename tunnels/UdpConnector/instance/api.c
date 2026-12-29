#include "structure.h"

#include "UdpConnector/interface.h"

tunnel_t *udpconnectorTunnelGetEntryTunnel(tunnel_t *t)
{
    const udpconnector_tstate_t *ts = tunnelGetConstState(t);
    return ts->domain_resolver.instance;
}

void udpconnectorTunnelSetDnsProvider(tunnel_t *t, tunnel_t *provider)
{
    domainresolverTunnelSetProvider(udpconnectorTunnelGetEntryTunnel(t), provider);
}
