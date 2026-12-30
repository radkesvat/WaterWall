#include "TcpAdapterCommon/adapter_io.h"
#include "TcpAdapterCommon/close_linger.h"

#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"

static const char *adapterName(const tcp_adapter_t *ls)
{
    return ls->write_upstream ? "TcpConnector" : "TcpListener";
}

static void detachSocket(tcp_adapter_t *ls)
{
    tunnelCancelDrain(&ls->write);
    if (ls->idle_handle != NULL)
    {
        local_idle_item_t *item = ls->idle_handle;
        ls->idle_handle         = NULL;
        if (UNLIKELY(! localidletableRemoveIdleItem(item->table, item)))
        {
            LOGF("%s: failed to remove idle item for FD:%x", adapterName(ls), wioGetFD(ls->io));
            abortProgramNow(1);
        }
    }
    tcpAdapterDetach(ls->io);
    ls->io = NULL;
}

void tcpAdapterCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    tcp_adapter_t *ls = lineGetState(line, t);
    wio_t         *io = ls->io;
    if (io != NULL)
    {
        // Normal completion already transferred any remaining output.
        assert(reason == kLineCleanupAbort || wioCheckWriteComplete(io));
        discard reason;
        detachSocket(ls);
        wioClose(io);
    }
    lineZeroState(ls, sizeof(*ls));
}

static void onSocketLoss(wio_t *io)
{
    tcp_adapter_t *ls = weventGetUserdata(io);
    assert(ls->io == io);
    LOGD("%s: terminal socket loss for FD:%x", adapterName(ls), wioGetFD(io));
    // Queued writes can fail before the connect callback. Only WIO knows
    // whether opening failed or the established stream lost data.
    const int                   error   = wioGetError(io);
    const wio_connect_failure_t failure = ls->write_upstream ? wioGetConnectFailure(io) : kWioConnectFailureNone;
    detachSocket(ls);
    if (failure == kWioConnectFailed || failure == kWioConnectTimedOut)
    {
        const line_failure_t cause = failure == kWioConnectTimedOut ? kLineFailureConnectTimeout : kLineFailureConnect;
        if (! tunnelTryRejectOpen(ls->tunnel, ls->line, cause, error))
            tunnelFailLine(ls->tunnel, ls->line);
        return;
    }
    tunnelFailLineWithCause(ls->tunnel, ls->line, kLineFailureTransport, error);
}

static void expireConnection(local_idle_item_t *item)
{
    tcp_adapter_t *ls = item->userdata;
    item->userdata    = NULL;
    ls->idle_handle   = NULL;
    // Stop drains the same inventory. Only real expiry merits a timeout warning.
    tunnelFailLineWithCause(ls->tunnel, ls->line, item->expiring ? kLineFailureIdleTimeout : kLineFailureShutdown, 0);
}

static void onReadEOF(wio_t *io)
{
    tcp_adapter_t *ls = weventGetUserdata(io);
    assert(ls->io == io);
    tunnelCancelRetry(ls->tunnel, ls->line, ! ls->write_upstream);
    LOGD("%s: received close for FD:%x (read EOF)", adapterName(ls), wioGetFD(io));
    if (ls->write_upstream && lineIsFallback(ls->line) && wioHasPeerWriteShutdown(io))
        lineMarkPeerWriteShutdown(ls->line);

    // Keep write progress and the idle item through all earlier WW input.
    tunnelCloseAfterInput(ls->tunnel, ls->line, ls->write_upstream);
}

bool tcpAdapterAttach(tunnel_t *t, line_t *line, wio_t *io, local_idle_table_t *table, bool write_upstream,
                      uint64_t initial_ms, uint64_t active_ms)
{
    tcp_adapter_t     *ls   = lineGetState(line, t);
    local_idle_item_t *item = localidletableCreateItem(table, (hash_t) wioGetID(io), ls, expireConnection, initial_ms);
    if (UNLIKELY(item == NULL))
        return false;
    *ls = (tcp_adapter_t) {.tunnel                 = t,
                           .line                   = line,
                           .io                     = io,
                           .idle_handle            = item,
                           .active_idle_timeout_ms = active_ms,
                           .write_upstream         = write_upstream};
    weventSetUserData(io, ls);
    wioSetCallBackReadEOF(io, onReadEOF);
    wioSetCallBackClose(io, onSocketLoss);
    return true;
}

static void recordProgress(tcp_adapter_t *ls)
{
    localidletableKeepIdleItemForAtleast(ls->idle_handle->table, ls->idle_handle, ls->active_idle_timeout_ms);
}

static tunnel_progress_t checkReadHandoff(tcp_adapter_t *ls)
{
    return ls->write_upstream ? tunnelWriteDownstream(ls->tunnel, ls->line)
                              : tunnelCheckListenerRead(ls->tunnel, ls->line);
}

/* A pause can arrive between reads. Forward the already received buffer
 * once, then stop the next receive until this handoff can progress. */
static bool waitForRead(tcp_adapter_t *ls)
{
    if (! ls->write_upstream && ls->line->watch_eof_while_paused)
    {
        if (wioPauseTcpReadWatchingEOF(ls->io) != 0)
            return false;
    }
    else
        wioPauseTcpRead(ls->io);

    const tunnel_progress_t progress = checkReadHandoff(ls);
    assert(progress != kTunnelFlowProceed);
    return progress == kTunnelFlowWaiting;
}

bool tcpAdapterStartRead(tcp_adapter_t *ls)
{
    tcpAdapterApplyReadPreference(ls);
    if (tunnelConsumerPaused(ls->tunnel, ls->line, ! ls->write_upstream))
        return waitForRead(ls);
    return wioRead(ls->io) == 0;
}

void tcpAdapterRetryRead(tunnel_t *t, line_t *line)
{
    tcp_adapter_t *ls = lineGetState(line, t);
    // Read EOF cancels this retry. Terminal loss aborts the line.
    assert(ls->io != NULL && ! wioHasReadEOF(ls->io));
    const tunnel_progress_t progress = checkReadHandoff(ls);
    if (progress != kTunnelFlowProceed)
    {
        // A reverse handshake can finish during replay while an earlier
        // hold still stops the listener. Keep data paused and watch for FIN.
        if (progress == kTunnelFlowWaiting && ! ls->write_upstream && line->watch_eof_while_paused)
            discard wioPauseTcpReadWatchingEOF(ls->io);
        return;
    }
    tcpAdapterApplyReadPreference(ls);
    discard wioRead(ls->io);
}

typedef struct
{
    tcp_adapter_t *adapter;
    sbuf_t        *buf;
} tcp_read_t;

static void forwardRead(void *context)
{
    const tcp_read_t *input    = context;
    tcp_adapter_t    *ls       = input->adapter;
    tunnel_t      *t    = ls->tunnel;
    line_t        *line = ls->line;
    sbuf_t           *buf      = input->buf;
    const bool upstream = ! ls->write_upstream;
    if (! tunnelCanSend(t, line, upstream))
    {
        // An earlier Finish may still be parked behind accepted writes.
        lineReuseBuffer(line, buf);
        wioPauseTcpRead(ls->io);
        return;
    }
    tcpAdapterApplyReadPreference(ls);
    recordProgress(ls);
    if (upstream)
        tunnelNextUpstreamPayload(t, line, buf);
    else
        tunnelPrevDownstreamPayload(t, line, buf);

    // Socket loss can still detach the WIO and abort the line inline.
    if (! lineCanStartWork(line, t))
        return;

    // A decoder may need more wire input for credit even with decoded
    // bytes parked farther along this direction. Wait only at our handoff.
    if (tunnelConsumerPaused(t, line, upstream) ||
        (tunnelProducerShouldYield(line, upstream) && tunnelNeighborPayloadBlocked(t, line, upstream)))
        discard waitForRead(ls);
}

void tcpAdapterOnRead(wio_t *io, sbuf_t *buf)
{
    tcp_adapter_t *ls = weventGetUserdata(io);
    assert(ls->io == io && sbufGetLength(buf) != 0);
    tcp_read_t input = {.adapter = ls, .buf = buf};
    if (! tunnelRunRoot(ls->tunnel, ls->line, forwardRead, &input))
    {
        bufferpoolReuseBuffer(wloopGetBufferPool(weventGetLoop(io)), buf);
        wioPauseTcpRead(io);
    }
}

static bool armWrite(tcp_adapter_t *ls)
{
    if (! tunnelRetainDrain(ls->tunnel, ls->line, &ls->write))
    {
        tunnelFailLine(ls->tunnel, ls->line);
        return false;
    }
    wioSetCallBackWrite(ls->io, tcpAdapterOnWriteComplete);
    return true;
}

static void onWriteProgress(void *userdata)
{
    tcp_adapter_t *ls = userdata;
    recordProgress(ls);
    tcpAdapterApplyReadPreference(ls);
    if (! wioCheckWriteComplete(ls->io))
    {
        discard armWrite(ls);
        return;
    }

    wioSetCallBackWrite(ls->io, NULL);
    tunnel_t *t    = ls->tunnel;
    line_t   *line = ls->line;
    if (tunnelFinishIsDeferred(t, line))
    {
        tunnelCompleteFinish(t, line);
        return;
    }

    // Even after the source seals its edge, earlier writes must replay.
    // Keep the source held through replay and a possible fresh short write.
    tunnelReleaseInput(t, line, ls->write_upstream);
}

void tcpAdapterOnWriteComplete(wio_t *io)
{
    tcp_adapter_t *ls = weventGetUserdata(io);
    assert(ls->io == io);
    // WIO reports positive progress, including a partial native send.
    const bool entered = tunnelRunDrain(&ls->write, onWriteProgress, ls);
    discard    entered;
}

void tcpAdapterWrite(tcp_adapter_t *ls, sbuf_t *buf)
{
    tcpAdapterApplyReadPreference(ls);
    const bool direct =
        (! ls->write_upstream || wioIsConnected(ls->io)) && wioCheckWriteComplete(ls->io) && sbufGetLength(buf) != 0;
    const int result = wioTryWriteTcp(ls->io, buf);
    if (UNLIKELY(result < 0))
    {
        if (result == kWioWriteOverflow)
            tunnelFailLineWithCause(ls->tunnel, ls->line, kLineFailureCapacity, 0);
        else if (result != kWioWriteTerminal)
            tunnelFailLine(ls->tunnel, ls->line);
        return;
    }
    if (result > 0)
        recordProgress(ls);
    if (wioCheckWriteComplete(ls->io))
        return;

    // Even a small connecting write needs a progress wake for inactivity
    // and a possible Finish. Only the pressure thresholds close the gate.
    if (! armWrite(ls) || ! tcpAdapterWriteNeedsBlock(ls->io, direct))
        return;

    tunnelHoldInput(ls->tunnel, ls->line, ls->write_upstream);
}

void tcpAdapterFinish(tcp_adapter_t *ls, bool linger, uint64_t max_discard_bytes)
{
    wio_t *io = ls->io;
    const int error = wioGetError(io);
    if (UNLIKELY(error != 0))
    {
        tunnelFailLineWithCause(ls->tunnel, ls->line, kLineFailureTransport, error);
        return;
    }
    if (ls->write_upstream && ! wioIsConnected(io))
    {
        // WIO starts accepted writes on connect, even without onConnect.
        // Keep this dial attached through the last positive send and skip Est.
        wioSetCallBackConnect(io, NULL);
        if (! wioCheckWriteComplete(io))
            tunnelDeferFinish(ls->tunnel, ls->line);
        return;
    }

#ifdef OS_LINUX
    if (linger && ! wioHasReadEOF(io))
    {
        // Arm reads while still attached. A registration failure is terminal
        // and must fail the line if output could not be preserved.
        if (wioRead(io) != 0 || ! tunnelDispatchHasTime(ls->line))
            return;
        local_idle_table_t *table = ls->idle_handle->table;
        detachSocket(ls);
        tcpAdapterBeginCloseLinger(io, table, max_discard_bytes);
        return;
    }
#else
    discard linger;
    discard max_discard_bytes;
#endif

    if (wioCheckWriteComplete(io))
        return;
    if (wioTryStartCloseDrain(io))
    {
        if (! tunnelDispatchHasTime(ls->line))
            return; // Cleanup still owns both the socket and its timer.
        detachSocket(ls);
        return;
    }
    // No independent deadline was installed. The original, registered
    // progress wake still owns the final remainder under the line deadline.
    tunnelDeferFinish(ls->tunnel, ls->line);
}
