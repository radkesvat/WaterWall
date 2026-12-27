#include "loggers/network_logger.h"
#include "structure.h"

static local_idle_table_t *tryEnsureWorkerIdleTable(tcplistener_tstate_t *ts, wloop_t *loop, wid_t wid)
{
    local_idle_table_t *table = ts->idle_tables[wid];
    if (table == NULL)
    {
        table                = localIdleTableTryCreate(loop);
        ts->idle_tables[wid] = table;
    }
    return table;
}

void tcplistenerOnInboundConnected(wevent_t *ev)
{
    wloop_t                *loop = weventGetLoop(ev);
    socket_accept_result_t *data = (socket_accept_result_t *) weventGetUserdata(ev);
    wio_t                  *io   = data->io;
    const wid_t             wid  = getLoopWorkerWID(loop);
    tunnel_t               *t    = data->tunnel;
    tcplistener_tstate_t   *ts   = tunnelGetState(t);

    assert(wid == data->wid);
    if (UNLIKELY(atomicLoadRelaxed(&ts->stopping)))
    {
        LOGD("TcpListener: rejecting accepted FD:%x because tunnel is stopping", wioGetFD(io));
        goto refuse_socket;
    }

    wioAttach(loop, io);

    if (tunnelGetChain(t)->supports_splice)
    {
        if (UNLIKELY(wioEnableSplice(io) != 0))
        {
            LOGE("TcpListener: failed to enable splice for FD:%x (errno:%d)", wioGetFD(io), errno);
            goto refuse_socket;
        }
    }

    local_idle_table_t *table = tryEnsureWorkerIdleTable(ts, loop, wid);
    if (UNLIKELY(table == NULL || wloopIsQuiescing(loop)))
        goto refuse_socket;

    line_t               *l  = lineCreateForTunnel(t, wid);
    tcplistener_lstate_t *ls = lineGetState(l, t);

    const sockaddr_u *peer_addr = (const sockaddr_u *) wioGetPeerAddr(io);

    l->routing_context.src_ctx.type_ip   = true; // we have a client ip
    l->routing_context.src_ctx.proto_tcp = true; // tcp client
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    sockaddrToIpAddr(peer_addr, &(l->routing_context.src_ctx.ip_address));
    l->routing_context.peer_source_port    = sockaddrPort((sockaddr_u *) peer_addr);
    l->routing_context.src_ctx.port        = data->real_localport;
    l->routing_context.local_listener_port = data->real_localport;

    if (loggerCheckWriteLevel(getNetworkLogger(), LOG_LEVEL_DEBUG))
    {
        char localaddrstr[SOCKADDR_STRLEN] = {0};
        char peeraddrstr[SOCKADDR_STRLEN]  = {0};

        sockaddr_u log_localaddr = *wioGetLocaladdrU(io);
        sockaddrSetPort(&log_localaddr, data->real_localport);

        LOGD("TcpListener: Accepted FD:%x  [%s] <= [%s]",
             wioGetFD(io),
             SOCKADDR_STR(&log_localaddr, localaddrstr),
             SOCKADDR_STR(wioGetPeerAddr(io), peeraddrstr));
    }

    if (! tcpAdapterAttach(t, l, io, table, false, ts->initial_idle_timeout_ms, ts->active_idle_timeout_ms))
    {
        LOGE("TcpListener: failed to register idle item for io id:%u FD:%x", wioGetID(io), wioGetFD(io));
        wioClose(io);
        socketacceptresultDestroy(data);
        tunnelCloseFrom(t, l);
        return;
    }
    wioSetCallBackRead(io, tcpAdapterOnRead);
    socketacceptresultDestroy(data);

    // Init always precedes the first Payload, including on a fresh companion.
    // Apply synchronous mode and pressure changes before the first receive.
    ls->starting = true;
    if (! lineCallWithRef(l, tunnelNextUpstreamInit, t) || ! lineCanStartWork(l, t) || ls->io != io)
        return;
    ls->starting = false;
    if (! tunnelCanSend(t, l, true))
        return;
    tcpAdapterApplyReadPreference(ls);
    if (! ls->read_paused)
        discard wioRead(io);
    else if (l->watch_eof_while_paused)
        discard wioPauseTcpReadWatchingEOF(io);
    return;

refuse_socket:
    wioClose(io);
    socketacceptresultDestroy(data);
}
