#include "structure.h"

#include "loggers/network_logger.h"

void udplistenerRequireCurrentLineWorker(const line_t *l, const char *callback_name)
{
    if (UNLIKELY(l == NULL || ! lineIsOnCurrentWorker(l)))
    {
        LOGF("UdpListener: %s arrived outside its line owner worker",
             callback_name != NULL ? callback_name : "flow callback");
        abortProgramNow(1);
    }
}

void udplistenerLinestateInitialize(udplistener_lstate_t *ls, line_t *l, tunnel_t *t, udpsock_t *uio,
                                    const sockaddr_u *peer_addr, const sockaddr_u *local_addr,
                                    const sockaddr_u *reply_source)
{
    assert(peer_addr != NULL);
    assert(local_addr != NULL);

    addresscontextFromSockAddrWithProtocol(&(l->routing_context.src_ctx), peer_addr, IP_PROTO_UDP);
    l->routing_context.peer_source_port = sockaddrPort((sockaddr_u *) peer_addr);
    addresscontextFromSockAddrWithProtocol(&l->routing_context.dest_ctx, local_addr, IP_PROTO_UDP);
    normalizeIpAddr(&l->routing_context.dest_ctx.ip_address);
    const uint16_t real_localport = l->routing_context.dest_ctx.port;
    addresscontextSetPort(&l->routing_context.src_ctx, real_localport);
    l->routing_context.local_listener_port = real_localport;

    *ls = (udplistener_lstate_t) {.line             = l,
                                  .uio              = uio,
                                  .tunnel           = t,
                                  .source_kind      = kUdpListenerSourceStatic,
                                  .dynamic_handle   = (udplistener_dynamic_endpoint_handle_t) {0},
                                  .bound_local_port = real_localport,
                                  .idle_handle      = NULL,
                                  .listener_fd      = uio->listener_fd,
                                  .read_paused      = false,
                                  .peer_addr        = *peer_addr,
                                  .local_addr       = *local_addr,
                                  .reply_source     = *reply_source,
                                  .route_reply      = udpReplySourceNeedsRoute(reply_source)};

    if (loggerCheckWriteLevel(getNetworkLogger(), LOG_LEVEL_DEBUG))
    {

        sockaddr_u log_localaddr = *local_addr;

        char localaddrstr[SOCKADDR_STRLEN] = {0};
        char peeraddrstr[SOCKADDR_STRLEN]  = {0};

        LOGD("UdpListener: Accepted FD:%x  [%s] <= [%s]",
             ls->listener_fd,
             SOCKADDR_STR(&log_localaddr, localaddrstr),
             SOCKADDR_STR((sockaddr_u *) peer_addr, peeraddrstr));
    }
}

void udplistenerLinestateDestroy(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard               reason;
    udplistener_lstate_t *ls = lineGetState(l, t);
    udpIngressDrop(&ls->ingress, l);
    if (ls->source_kind == kUdpListenerSourceDynamic)
        udplistenerDetachDynamicLine(ls);
    if (ls->idle_handle != NULL)
    {
        local_idle_item_t *idle = ls->idle_handle;
        ls->idle_handle         = NULL;
        if (! localidletableRemoveIdleItem(idle->table, idle))
        {
            LOGF("UdpListener: failed to remove idle item for FD:%x", ls->listener_fd);
            abortProgramNow(1);
        }
    }
    lineZeroState(ls, sizeof(*ls));
}
