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

/* The socket and idle item have already detached. */
void tcpconnectorInitiateClose(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l, tcpconnectorLinestateDestroy);
}

void tcpconnectorOnClose(wio_t *io)
{
    tcpconnector_lstate_t *ls = (tcpconnector_lstate_t *) (weventGetUserdata(io));
    if (ls != NULL)
    {
        LOGD("TcpConnector: received close for FD:%x ", wioGetFD(io));
        weventSetUserData(ls->io, NULL);

        line_t                *l  = ls->line;
        tunnel_t              *t  = ls->tunnel;
        tcpconnector_tstate_t *ts = tunnelGetState(t);

        if (lineIsFallback(l) && wioHasPeerWriteShutdown(io) && wioGetError(io) == 0)
        {
            lineMarkPeerWriteShutdown(l);
        }

        local_idle_item_t *idle_item = ls->idle_handle;
        ls->idle_handle              = NULL;
        bool removed                 = localidletableRemoveIdleItem(tcpconnectorGetLineIdleTable(ts, l), idle_item);
        if (! removed)
        {
            LOGF("TcpConnector: failed to remove idle item for FD:%x ", wioGetFD(io));
            abortProgramNow(1);
        }
        tcpconnectorInitiateClose(t, l);
    }
    else
    {
        LOGD("TcpConnector: sent close for FD:%x ", wioGetFD(io));
    }
}

static void onRecv(wio_t *io, sbuf_t *buf)
{
    tcpconnector_lstate_t *lstate = weventGetUserdata(io);
    if (UNLIKELY(lstate == NULL || ! lineCanStartWork(lstate->line, lstate->tunnel)))
    {
        // WIO can still deliver reads after the line detaches while queued writes drain.
        bufferpoolReuseBuffer(wloopGetBufferPool(weventGetLoop(io)), buf);
        return;
    }
    tunnel_t              *t  = lstate->tunnel;
    line_t                *l  = lstate->line;
    tcpconnector_tstate_t *ts = tunnelGetState(t);
    tcpconnector_lstate_t *ls = lineGetState(l, t);
    tcpconnectorApplyReadPreference(ls);
    localidletableKeepIdleItemForAtleast(tcpconnectorGetLineIdleTable(ts, l), ls->idle_handle, kReadWriteTimeoutMs);

    tunnelPrevDownStreamPayload(t, l, buf);
}

static bool resumeWriteQueue(tcpconnector_lstate_t *lstate)
{
    line_t   *line = lstate->line;
    tunnel_t *t    = lstate->tunnel;
    wio_t    *io   = lstate->io;
    // Suppress synchronous WIO completion reentry until this FIFO drain yields.
    wioSetCallBackWrite(io, NULL);
    awqReleaseCompleted(&lstate->write_queue);
    sbuf_t *buf;
    while ((buf = awqNextToWrite(&lstate->write_queue, lineGetBufferPool(line))) != NULL)
    {
        const uint32_t bytes  = sbufGetLength(buf);
        const int      nwrite = wioWriteWithHint(io, buf, awqGetQueuedBytes(&lstate->write_queue) != 0);
        if (UNLIKELY(! lineCanStartWork(line, t)))
            return false;
        const awq_write_result_t result = awqAfterWrite(&lstate->write_queue, nwrite, bytes, wioGetWriteBufSize(io));
        if (UNLIKELY(result == kAwqWriteFailed))
            return false;
        if (result == kAwqWriteBlocked)
        {
            wioSetCallBackWrite(io, tcpconnectorOnWriteComplete);
            return false;
        }
    }
    return true;
}

void tcpconnectorOnOutBoundConnected(wio_t *upstream_io)
{
    tcpconnector_lstate_t *lstate = weventGetUserdata(upstream_io);
    if (UNLIKELY(lstate == NULL || ! lineCanStartWork(lstate->line, lstate->tunnel)))
    {
        // The line can detach before WIO reports that the connection succeeded.
        return;
    }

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
    if (! lstate->read_paused)
    {
        if (UNLIKELY(wioRead(lstate->io) != 0))
        {
            return;
        }
    }

    lineRef(l);
    const bool drained = resumeWriteQueue(lstate);
    if (lineCanStartWork(l, t))
    {
        // Transport readiness is independent of application write backpressure.
        tunnelPrevDownStreamEst(t, l);
        if (lineCanStartWork(l, t) && drained && awqTakeResume(&lstate->write_queue))
        {
            tunnelPrevDownStreamResume(t, l);
        }
    }
    lineUnref(l);
}

void tcpconnectorFlushWriteQueue(tcpconnector_lstate_t *lstate)
{
    assert(lstate->io != NULL && ! wioIsClosed(lstate->io));

    sbuf_t *buf;
    while ((buf = awqPopForFinish(&lstate->write_queue, lineGetBufferPool(lstate->line))) != NULL)
    {
        wioWriteWithHint(lstate->io, buf, awqGetQueuedBytes(&lstate->write_queue) != 0);
    }
}

void tcpconnectorOnWriteComplete(wio_t *io)
{
    tcpconnector_lstate_t *ls = weventGetUserdata(io);
    if (ls == NULL || ! lineCanStartWork(ls->line, ls->tunnel))
        return;
    tcpconnectorApplyReadPreference(ls);
    awqRefreshPending(&ls->write_queue, wioGetWriteBufSize(io));
    if (! wioCheckWriteComplete(io))
        return;
    line_t   *line = ls->line;
    tunnel_t *t    = ls->tunnel;
    lineRef(line);
    if (resumeWriteQueue(ls))
    {
        if (awqTakeResume(&ls->write_queue))
            tunnelPrevDownStreamResume(t, line);
    }
    lineUnref(line);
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
    weventSetUserData(ls->io, NULL);
    wioSetCallBackWrite(ls->io, NULL);
    tcpconnectorFlushWriteQueue(ls);
    wioClose(ls->io);
    tcpconnectorInitiateClose(t, l);
}
