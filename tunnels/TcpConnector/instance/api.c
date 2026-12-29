#include "structure.h"

#include "TcpConnector/interface.h"

tunnel_t *tcpconnectorTunnelGetEntryTunnel(tunnel_t *t)
{
    const tcpconnector_tstate_t *ts = tunnelGetConstState(t);
    return ts->domain_resolver.instance;
}

void tcpconnectorTunnelSetDnsProvider(tunnel_t *t, tunnel_t *provider)
{
    domainresolverTunnelSetProvider(tcpconnectorTunnelGetEntryTunnel(t), provider);
}
