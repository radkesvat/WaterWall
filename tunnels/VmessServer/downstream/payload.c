#include "internal.h"
#include "tunnel_dispatch.h"

input_result_t vmessserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t               *buf = inputTake(input);
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing))
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    if (ls->line_kind == kVmessServerLineKindUdpRemote || ls->line_kind == kVmessServerLineKindTcpService)
    {
        line_t *client_l = ls->client_line;

        if (UNLIKELY(client_l == NULL || ! tunnelDispatchAdmitCallback(client_l, t)))
        {
            lineReuseBuffer(l, buf);
            return kInputReady;
        }

        vmessserver_lstate_t *client = lineGetState(client_l, t);
        /* Sibling cleanup can flush replies to a closing carrier. A TCP
         * service can also reply after the wire reader leaves but before
         * Finish reaches this slot. Drop the reply before charging it so
         * the wire can still drain accepted uploads. */
        if (client->phase == kVmessServerPhaseClosing ||
            ((client->packetaddr || ls->line_kind == kVmessServerLineKindTcpService) &&
             tunnelOutputSealed(t, client_l, false)))
        {
            lineReuseBuffer(l, buf);
            return kInputReady;
        }

        const size_t length = sbufGetLength(buf);
        if (client->packetaddr)
        {
            const address_context_t *target  = &ls->udp_target;
            vmess_packet_addr_t      address = {
                     .address_type = addresscontextIsIpv4(target) ? kVmessAtypIpv4 : kVmessAtypIpv6, .port = target->port};
            memoryCopy(address.address,
                       addresscontextIsIpv4(target) ? (const void *) &target->ip_address.u_addr.ip4.addr
                                                    : (const void *) &target->ip_address.u_addr.ip6,
                       addresscontextIsIpv4(target) ? 4 : 16);
            size_t prefix = vmessPacketAddrHeaderSize(&address);
            if (length > vmessBodyMaxPlaintext(client->output_crypto.security, client->output_crypto.options) - prefix)
            {
                vmessserverDrop(client, kVmessServerReasonUdpOversize);
                lineReuseBuffer(l, buf);
                return kInputReady;
            }
            buffer_pool_t *pool = lineGetBufferPool(l);
            sbuf_t *wrapped     = bufferpoolGetBestFit(pool, (prefix + length), bufferpoolGetLargeBufferPadding(pool));
            size_t           written = 0;
            wcrypto_status_t encoded = vmessPacketAddrEncode(&address, sbufGetMutablePtr(wrapped), prefix, &written);
            assert(encoded == kWCryptoOk && written == prefix);
            discard encoded;
            /* UDP is ordinary, but use the representation helper so all accepted
             * buffers settle through the same ownership path. */
            sbufReadRangeToMemory(buf, sbufGetMutablePtr(wrapped) + prefix, length);
            sbufSetLength(wrapped, (prefix + length));
            lineReuseBuffer(l, buf);
            buf = wrapped;
        }
        vmessserverForwardResponse(ls, buf, length);
        return kInputReady;
    }

    assert(ls->phase == kVmessServerPhaseFallback);
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
