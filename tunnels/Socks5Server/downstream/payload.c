#include "internal.h"

#include "loggers/network_logger.h"
#include "net/datagram_peer.h"

void socks5serverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Payload");
    socks5server_lstate_t *ls = lineGetState(l, t);

    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        if (sbufGetLength(buf) == 0)
        {
            lineReuseBuffer(l, buf);
            return;
        }

        if (ls->phase == kSocks5ServerPhaseTcpEstablished && ! ls->control_draining &&
            bufferqueueGetEntryCount(&ls->pending_down) == 0)
        {
            tunnelPrevDownStreamPayload(t, l, buf);
            return;
        }

        if (ls->phase == kSocks5ServerPhaseConnectStarting || ls->phase == kSocks5ServerPhaseTcpEstablished)
        {
            if (LIKELY(socks5serverQueueControl(t, l, buf, false)))
                discard socks5serverDrainControl(t, l);
            return;
        }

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
        bool    client_alive;

        if (client_l == NULL || ! ls->client_line_ref_held || ! lineIsAlive(client_l))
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
        if (! socks5WrapUdpPayload(l, &buf, source))
        {
            lineReuseBuffer(l, buf);
            socks5serverCloseUdpRemoteLine(t, l);
            return;
        }

        /* The client callback can synchronously finish client_l. Its nested
         * Socks5Server close drains every registered UDP remote, including
         * this exact line. Keep the remote allocation present until the
         * outer frame can observe whether that owner path already closed it. */
        lineRef(l);
        client_alive = lineCallWithRefWithBuf(client_l, tunnelPrevDownStreamPayload, t, buf);

        if (! lineIsAlive(l))
        {
            lineUnref(l);
            return;
        }

        if (! client_alive)
        {
            socks5serverCloseUdpRemoteLine(t, l);
        }
        lineUnref(l);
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

    tunnelPrevDownStreamPayload(t, l, buf);
}
