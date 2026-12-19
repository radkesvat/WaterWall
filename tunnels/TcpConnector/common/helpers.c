#include "structure.h"

#include "loggers/network_logger.h"

local_idle_table_t *tcpconnectorTryEnsureLineIdleTable(tcpconnector_tstate_t *ts, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    const wid_t wid = lineGetWID(l);

    local_idle_table_t *table = ts->idle_tables[wid];
    if (table == NULL)
    {
        table                = localIdleTableTryCreate(getWorkerLoop(wid));
        ts->idle_tables[wid] = table;
    }

    return table;
}

local_idle_table_t *tcpconnectorGetLineIdleTable(tcpconnector_tstate_t *ts, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    local_idle_table_t *table = ts->idle_tables[lineGetWID(l)];
    if (UNLIKELY(table == NULL))
    {
        LOGF("TcpConnector: missing idle table for a registered line");
        abortProgramNow(1);
    }
    return table;
}

/* A registered adapter owns the idle item until it detaches. The loop
 * still owns descriptor release if the socket is already terminal. */
void tcpconnectorInitiateClose(tunnel_t *t, line_t *l)
{
    tcpconnector_lstate_t *ls   = lineGetState(l, t);
    tcpconnector_tstate_t *ts   = tunnelGetState(t);
    local_idle_item_t     *item = ls->idle_handle;
    ls->idle_handle             = NULL;
    if (UNLIKELY(! localidletableRemoveIdleItem(tcpconnectorGetLineIdleTable(ts, l), item)))
    {
        LOGF("TcpConnector: failed to remove idle item for FD:%x ", wioGetFD(ls->io));
        abortProgramNow(1);
    }
    tcpAdapterDetach(ls->io);
    wioClose(ls->io);
    tunnelCloseFrom(t, l, tcpconnectorLinestateDestroy);
}

void tcpconnectorOnClose(wio_t *io)
{
    tcpconnector_lstate_t *ls = (tcpconnector_lstate_t *) (weventGetUserdata(io));
    assert(ls != NULL && ls->io == io);
    LOGD("TcpConnector: received close for FD:%x ", wioGetFD(io));
    line_t *l = ls->line;
    if (lineIsFallback(l) && wioHasPeerWriteShutdown(io) && wioGetError(io) == 0)
        lineMarkPeerWriteShutdown(l);
    tcpconnectorInitiateClose(ls->tunnel, l);
}

static void onRecv(wio_t *io, sbuf_t *buf)
{
    tcpconnector_lstate_t *ls = weventGetUserdata(io);
    assert(ls != NULL && ls->io == io);
    tunnel_t              *t  = ls->tunnel;
    line_t                *l  = ls->line;
    tcpconnector_tstate_t *ts = tunnelGetState(t);
    tcpconnectorApplyReadPreference(ls);
    localidletableKeepIdleItemForAtleast(tcpconnectorGetLineIdleTable(ts, l), ls->idle_handle, kReadWriteTimeoutMs);

    tunnelPrevDownStreamPayload(t, l, buf);
}

static void releaseWritePause(void *userdata)
{
    tcpconnector_lstate_t *ls = userdata;
    if (wioCheckWriteComplete(ls->io) && awqTakeResume(&ls->write_queue))
        tunnelPrevDownStreamResume(ls->tunnel, ls->line);
}

static void resumeAfterWrites(tcpconnector_lstate_t *ls)
{
    // Est and the last write completion share this decision. An Est
    // reply can block the socket again while the old Pause is outstanding.
    if (awqResumePending(&ls->write_queue))
    {
        const bool admitted = tunnelAfterFeedback(ls->line, &ls->resume_feedback, releaseWritePause, ls);
        discard    admitted; // Quiescence keeps the Pause in force through owner drain.
    }
}

void tcpconnectorOnOutBoundConnected(wio_t *upstream_io)
{
    tcpconnector_lstate_t *lstate = weventGetUserdata(upstream_io);
    assert(lstate != NULL && lstate->io == upstream_io);

    tunnel_t *t = lstate->tunnel;
    line_t   *l = lstate->line;
    wioSetCallBackRead(upstream_io, onRecv);

    if (loggerCheckWriteLevel(getNetworkLogger(), LOG_LEVEL_DEBUG))
    {
        char localaddrstr[SOCKADDR_STRLEN] = {0};
        char peeraddrstr[SOCKADDR_STRLEN]  = {0};

        LOGD("TcpConnector: connection succeed FD:%x [%s] => [%s]",
             wioGetFD(upstream_io),
             SOCKADDR_STR(wioGetLocaladdr(upstream_io), localaddrstr),
             SOCKADDR_STR(wioGetPeerAddr(upstream_io), peeraddrstr));
    }

    tcpconnectorApplyReadPreference(lstate);
    if (! lstate->read_paused && wioRead(upstream_io) != 0)
        return;

    const awq_write_result_t result =
        tcpAdapterDrainWrites(upstream_io, &lstate->write_queue, tcpconnectorOnWriteComplete);
    if (result == kAwqWriteFailed)
        return;

    // Transport readiness is independent of application write backpressure.
    if (! awqResumePending(&lstate->write_queue))
    {
        tunnelPrevDownStreamEst(t, l);
        return;
    }

    // On a direct call the entire exchange can finish before Est returns.
    if (lineCallWithRef(l, tunnelPrevDownStreamEst, t) && lstate->io == upstream_io)
        resumeAfterWrites(lstate);
}

void tcpconnectorOnWriteComplete(wio_t *io)
{
    tcpconnector_lstate_t *ls = weventGetUserdata(io);
    assert(ls != NULL && ls->io == io);
    tcpconnectorApplyReadPreference(ls);
    awqRefreshPending(&ls->write_queue, wioGetWriteBufSize(io));
    if (! wioCheckWriteComplete(io))
        return;
    const awq_write_result_t result = tcpAdapterDrainWrites(io, &ls->write_queue, tcpconnectorOnWriteComplete);
    if (result == kAwqWriteComplete)
        resumeAfterWrites(ls);
}

void tcpconnectorOnIdleConnectionExpire(local_idle_item_t *idle_tcp)
{
    tcpconnector_lstate_t *ls = idle_tcp->userdata;

    assert(ls != NULL && ls->tunnel != NULL);

    idle_tcp->userdata = NULL;
    ls->idle_handle    = NULL; // mark as removed

    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;

    LOGW("TcpConnector: expired 1 tcp connection on FD:%x ", wioGetFD(ls->io));
    tcpAdapterDetachAndFlush(ls->io, &ls->write_queue);
    wioClose(ls->io);
    tunnelCloseFrom(t, l, tcpconnectorLinestateDestroy);
}
