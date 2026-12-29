#include "structure.h"

#include "loggers/network_logger.h"

static void recordReply(tunnel_t *t, line_t *line, uint64_t sent_ms)
{
    udplistener_lstate_t *ls = lineGetState(line, t);
    if (ls->idle_handle == NULL)
        return; // A peer expiry can precede a cross-worker receipt.
    // The origin worker may have sampled its clock before the socket worker sent the reply.
    const uint64_t now      = wloopNowMonotonicMS(getCurrentWorkerLoop());
    const uint64_t deadline = sent_ms > UINT64_MAX - kUdpKeepExpireTime ? UINT64_MAX : sent_ms + kUdpKeepExpireTime;
    if (deadline > now)
        localidletableKeepIdleItemForAtleast(ls->idle_handle->table, ls->idle_handle, deadline - now);
}

input_result_t udplistenerTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    udplistenerRequireCurrentLineWorker(l, "downstream Payload");
    udplistener_lstate_t *ls = lineGetState(l, t);

    if (ls->source_kind == kUdpListenerSourceStatic)
    {
        if (udpsockIsRetired(ls->uio))
        {
            inputDrop(input);
            return kInputReady;
        }
        postUdpWriteFrom(ls->uio,
                         lineGetWID(l),
                         inputTake(input),
                         ls->peer_addr,
                         ls->route_reply ? (sockaddr_u) {0} : ls->reply_source,
                         (udp_write_receipt_t) {.owner = t, .line = l, .sent = recordReply});
        return kInputReady;
    }

    assert(ls->source_kind == kUdpListenerSourceDynamic);
    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(t, ls->dynamic_handle);
    if (ep != NULL && ep->line == l && ep->state == kDynamicEndpointActive && ls->bound_local_port != 0 &&
        ep->bound_local_port == ls->bound_local_port && sockaddrPort(&ep->pinned_peer_addr) != 0)
    {
        const size_t bytes   = inputLength(input);
        const int    written = wioWriteDatagramChecked(ep->wio, inputTake(input), &ep->pinned_peer_addr, NULL);
        if (written >= 0 && (size_t) written == bytes)
            recordReply(t, l, wloopNowMonotonicMS(getCurrentWorkerLoop()));
        return kInputReady;
    }

    inputDrop(input);
    return kInputReady;
}
