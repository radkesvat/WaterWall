#include "internal.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"
#include "net/datagram_peer.h"

void socks5serverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Payload");
    socks5server_lstate_t *ls = lineGetState(l, t);

    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        /* Successful CONNECT has already handed off to the defaults.
         * A refused Init may still have queued a reply before its Finish. */
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->kind == kSocks5ServerLineKindUdpRemote)
    {
        if (ls->phase == kSocks5ServerPhaseClosing)
        {
            lineReuseBuffer(l, buf);
            return;
        }

        line_t *client_l = ls->client_line;

        if (client_l == NULL || ! ls->client_line_ref_held || ! tunnelDispatchAdmitCallback(client_l, t))
        {
            lineReuseBuffer(l, buf);
            socks5serverCloseUdpRemoteLine(t, l);
            return;
        }

        socks5server_lstate_t *client_ls = lineGetState(client_l, t);
        if (client_ls->kind != kSocks5ServerLineKindUdpClient ||
            ! udplistenerDynamicEndpointHandleEquals(client_ls->dynamic_handle, ls->dynamic_handle) ||
            ! socks5serverAssociationIsActive(t,
                                              lineGetWID(client_l),
                                              client_ls->dynamic_handle,
                                              lineGetRoutingContext(client_l)->local_listener_port,
                                              NULL))
        {
            lineReuseBuffer(l, buf);
            socks5serverCloseUdpRemoteLine(t, l);
            return;
        }

        address_context_t        sender = {0};
        const address_context_t *source =
            datagramPeerTake(buf, &sender) ? &sender : lineGetDestinationAddressContext(l);
        if (! socks5WrapUdpPayload(t, l, &buf, source))
        {
            lineReuseBuffer(l, buf);
            socks5serverCloseUdpRemoteLine(t, l);
            return;
        }

        tunnelPrevDownstreamPayload(t, client_l, buf);
        return;
    }

    if (ls->kind == kSocks5ServerLineKindUdpClient)
    {
        /* A dynamic client line never initializes its next side; fail closed. */
        lineReuseBuffer(l, buf);
        socks5serverRejectUdpClientLine(t, l);
        return;
    }

    if (ls->kind == kSocks5ServerLineKindRejected)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    tunnelPrevDownstreamPayload(t, l, buf);
}
