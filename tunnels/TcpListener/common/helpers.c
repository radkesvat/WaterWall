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

local_idle_table_t *tcplistenerGetLineIdleTable(tcplistener_tstate_t *ts, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    local_idle_table_t *table = ts->idle_tables[lineGetWID(l)];
    if (UNLIKELY(table == NULL))
    {
        LOGF("TcpListener: missing idle table for a registered line");
        abortProgramNow(1);
    }
    return table;
}

/* A registered adapter owns the idle item until it detaches. The loop
 * still owns descriptor release if the socket is already terminal. */
void tcplistenerInitiateClose(tunnel_t *t, line_t *l)
{
    tcplistener_lstate_t *ls   = lineGetState(l, t);
    tcplistener_tstate_t *ts   = tunnelGetState(t);
    local_idle_item_t    *item = ls->idle_handle;
    ls->idle_handle            = NULL;
    if (UNLIKELY(! localidletableRemoveIdleItem(tcplistenerGetLineIdleTable(ts, l), item)))
    {
        LOGF("TcpListener: failed to remove idle item for FD:%x ", wioGetFD(ls->io));
        abortProgramNow(1);
    }
    tcpAdapterDetach(ls->io);
    wioCloseAfterDrain(ls->io);
    tunnelCloseFrom(t, l, tcplistenerLinestateDestroy);
}

/* A receiver can work through its input more slowly than the socket delivers
 * it, without ever asking for Pause. Stop at the common yield mark. The queue
 * limit behind it closes the line. The consumer's Pause is a separate hold. */
static void resumeBacklog(void *userdata)
{
    tcplistener_lstate_t *ls = userdata;
    if (ls->read_paused)
        return;
    tcplistenerApplyReadPreference(ls);
    discard wioRead(ls->io);
}

static void onRecv(wio_t *io, sbuf_t *buf)
{
    tcplistener_lstate_t *ls = weventGetUserdata(io);
    assert(ls != NULL && ls->io == io);
    line_t               *l  = ls->line;
    tunnel_t             *t  = ls->tunnel;
    tcplistener_tstate_t *ts = tunnelGetState(t);

    tcplistenerApplyReadPreference(ls);
    localidletableKeepIdleItemForAtleast(
        tcplistenerGetLineIdleTable(ts, l), ls->idle_handle, ts->active_idle_timeout_ms);

    lineRef(l);
    tunnelNextUpstreamPayload(t, l, buf);
    if (lineCanStartWork(l, t) && UNLIKELY(tunnelPayloadShouldYield(l, true)) &&
        ! tunnelFeedbackPending(&ls->backlog) && tunnelAfterPayload(l, true, &ls->backlog, resumeBacklog, ls) &&
        ! ls->read_paused)
        tcplistenerStopRead(ls);
    lineUnref(l);
}

static void onClose(wio_t *io)
{
    tcplistener_lstate_t *ls = (tcplistener_lstate_t *) (weventGetUserdata(io));
    assert(ls != NULL && ls->io == io);
    LOGD("TcpListener: received close for FD:%x ", wioGetFD(io));
    tcplistenerInitiateClose(ls->tunnel, ls->line);
}

static void settleSocket(void *userdata)
{
    tcplistener_lstate_t *ls = userdata;
    if (ls->starting)
    {
        ls->starting = false;
        tcplistenerApplyReadPreference(ls);
        if (! ls->read_paused)
        {
            if (UNLIKELY(wioRead(ls->io) != 0))
                return;
        }
        else if (ls->line->watch_eof_while_paused && wioPauseTcpReadWatchingEOF(ls->io) != 0)
            return;
    }

    // An earlier queued reply can block the writer again before Resume.
    if (tcpAdapterResumeWrite(ls->io))
        tunnelNextUpstreamResume(ls->tunnel, ls->line);
}

static void awaitSocketFeedback(tcplistener_lstate_t *ls)
{
    const bool admitted = tunnelAfterFeedback(ls->line, &ls->feedback, settleSocket, ls);
    discard    admitted; // Quiescence leaves the holds in place through idle inventory drain.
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
    if (UNLIKELY(table == NULL))
        goto refuse_socket;

    line_t               *l  = lineCreateForTunnel(t, wid);
    tcplistener_lstate_t *ls = lineGetState(l, t);

    tcplistenerLinestateInitialize(ls, io, t, l);

    const sockaddr_u *peer_addr = (const sockaddr_u *) wioGetPeerAddr(io);

    l->routing_context.src_ctx.type_ip   = true; // we have a client ip
    l->routing_context.src_ctx.proto_tcp = true; // tcp client
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    sockaddrToIpAddr(peer_addr, &(l->routing_context.src_ctx.ip_address));
    l->routing_context.peer_source_port    = sockaddrPort((sockaddr_u *) peer_addr);
    l->routing_context.src_ctx.port        = data->real_localport;
    l->routing_context.local_listener_port = data->real_localport;

    weventSetUserData(io, ls);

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

    socketacceptresultDestroy(data);

    wioSetCallBackRead(io, onRecv);
    wioSetCallBackClose(io, onClose);
    // wioSetReadTimeout(io, 1600 * 1000);

    ls->idle_handle = localidletableCreateItem(
        table, tcplistenerIdleKey(io), ls, tcplistenerOnIdleConnectionExpire, ts->initial_idle_timeout_ms);
    if (UNLIKELY(ls->idle_handle == NULL))
    {
        LOGE("TcpListener: failed to register idle item for io id:%u FD:%x", wioGetID(io), wioGetFD(io));
        tcpAdapterDetach(io);
        wioClose(io);
        tunnelCloseFrom(t, l, tcplistenerLinestateDestroy);
        return;
    }

    /* A direct Init can retire this source. In a loop callback an already
     * pressured Mux parent can still have a Pause waiting behind a yield. */
    if (lineCallWithRef(l, tunnelNextUpstreamInit, t) && ls->io != NULL)
        awaitSocketFeedback(ls);
    return;

refuse_socket:
    wioClose(io);
    socketacceptresultDestroy(data);
}

void tcplistenerOnWriteComplete(wio_t *io)
{
    tcplistener_lstate_t *ls = weventGetUserdata(io);
    assert(ls != NULL && ls->io == io);
    tcplistenerApplyReadPreference(ls);
    if (wioCheckWriteComplete(io))
        awaitSocketFeedback(ls);
}

void tcplistenerOnIdleConnectionExpire(local_idle_item_t *idle_tcp)
{
    tcplistener_lstate_t *ls = idle_tcp->userdata;

    assert(ls != NULL && ls->tunnel != NULL);

    idle_tcp->userdata = NULL;
    ls->idle_handle    = NULL; // mark as removed

    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;

    LOGW("TcpListener: expired 1 tcp connection on FD:%x ", wioGetFD(ls->io));
    tcpAdapterDetach(ls->io);
    wioCloseAfterDrain(ls->io);
    tunnelCloseFrom(t, l, tcplistenerLinestateDestroy);
}
