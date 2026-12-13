#include "internal.h"

#include "loggers/network_logger.h"

static bool resolveDynamicProvider(tunnel_t *t)
{
    tunnel_chain_t *chain = tunnelGetChain(t);
    if (chain == NULL || ! tunnelchainIsFinalized(chain))
        return false;

    /* Only prev describes the selected branch. A Router's next points to
     * its default, even when this server is bound to another rule. */
    const hash_t udp      = calcHashBytes("UdpListener", sizeof("UdpListener") - 1);
    const hash_t tcp_udp  = calcHashBytes("TcpUdpListener", sizeof("TcpUdpListener") - 1);
    tunnel_t    *listener = t->prev;
    for (uint16_t hops = 0; listener != NULL && hops < kMaxChainLen; ++hops, listener = listener->prev)
    {
        if (tunnelGetChain(listener) != chain)
            return false;
        if (listener->node == NULL)
            continue;

        udplistener_dynamic_provider_t provider;
        if (listener->node->hash_type == udp)
            provider = udplistenerGetDynamicProvider(listener);
        else if (listener->node->hash_type == tcp_udp)
            provider = tcpudplistenerGetDynamicProvider(listener);
        else
            continue;

        /* TcpUdpListener's private UDP child enters the wrapper through next. */
        if (provider.instance == NULL || tunnelGetChain(provider.instance) != chain ||
            (provider.instance != listener && provider.instance->next != listener) || provider.open == NULL ||
            provider.activate == NULL || provider.close == NULL || provider.get_line_info == NULL)
            return false;

        socks5server_tstate_t *ts = tunnelGetState(t);
        ts->dynamic_provider      = provider;
        return true;
    }
    return false;
}

void socks5serverTunnelOnPrepare(tunnel_t *t)
{
    socks5server_tstate_t *ts = tunnelGetState(t);

    if (ts->allow_udp && ! resolveDynamicProvider(t))
    {
        LOGF("Socks5Server: could not resolve dynamic UDP provider from preceding UdpListener / TcpUdpListener in "
             "chain");
        startupFailureRecord(1);
        return;
    }

    if (ts->no_auth)
    {
        return;
    }

    if (ts->auth_client_node == NULL)
    {
        LOGF("Socks5Server: auth-client-node-name was not resolved during create");
        startupFailureRecord(1);
        return;
    }

    ts->auth_client_tunnel = ts->auth_client_node->instance;
    if (ts->auth_client_tunnel == NULL)
    {
        LOGF("Socks5Server: AuthenticationClient node \"%s\" instance is not available", ts->auth_client_node->name);
        startupFailureRecord(1);
        return;
    }
}
