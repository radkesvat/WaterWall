#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Init");

    const address_context_transport_t transport   = addresscontextClassifyTransport(lineGetSourceAddressContext(l));
    const bool                        packet_line = tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l);
    if (! packet_line)
    {
        if (transport != kAddressContextTransportTcp && transport != kAddressContextTransportUdp)
        {
            socks5serverLinestateInitialize(lineGetState(l, t), t, l, kSocks5ServerLineKindRejected);
            LOGW("Socks5Server: rejecting normal ingress without an exact TCP or UDP source protocol");
            return;
        }

        if (tunnelSelectAndPublishTransport(t, l, transport) == 0)
        {
            tunnelCloseFrom(t, l);
            return;
        }
    }

    if (transport == kAddressContextTransportTcp)
    {
        socks5serverLinestateInitialize(lineGetState(l, t), t, l, kSocks5ServerLineKindControlTcp);
        socks5server_tstate_t *ts = tunnelGetState(t);
        if (ts->allow_udp && ! ts->allow_connect)
        {
            linePreferOrdinaryReadBoth(l);
        }
        return;
    }

    if (transport == kAddressContextTransportUdp)
    {
        if (packet_line)
        {
            socks5serverLinestateInitialize(lineGetState(l, t), t, l, kSocks5ServerLineKindNone);
            return;
        }

        const udplistener_dynamic_endpoint_handle_t handle = socks5serverUdpClientHandle(t, l);
        const socks5server_assoc_entry_t           *assoc  = socks5serverFindActiveAssociation(t, l, handle);
        if (! assoc)
        {
            socks5serverLinestateInitialize(lineGetState(l, t), t, l, kSocks5ServerLineKindRejected);
            LOGW("Socks5Server: rejected UDP ingress without an active local dynamic endpoint association on worker %u",
                 (unsigned int) lineGetWID(l));
            return;
        }

        socks5server_lstate_t *ls = lineGetState(l, t);
        socks5serverLinestateInitialize(ls, t, l, kSocks5ServerLineKindUdpClient);
        ls->dynamic_handle = handle;
        lineAddUser(l, &assoc->user_handle, assoc->auth_username, assoc->auth_password);
        return;
    }

    socks5serverLinestateInitialize(lineGetState(l, t), t, l, kSocks5ServerLineKindNone);
    tunnelNextUpstreamInit(t, l);
}
