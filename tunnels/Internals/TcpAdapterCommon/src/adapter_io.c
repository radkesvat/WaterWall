#include "TcpAdapterCommon/adapter_io.h"
#include "TcpAdapterCommon/close_linger.h"

#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"

static const char *adapterName(const tcp_adapter_t *ls)
{
    return ls->write_upstream ? "TcpConnector" : "TcpListener";
}

static void detachSocket(tcp_adapter_t *ls)
{
    tunnelCancelFeedback(&ls->read_ready);
    tunnelCancelFeedback(&ls->resume);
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
    // The WIO has already discarded its queue. Sever this association now,
    // even when Abort must wait for an active flow callback to return.
    detachSocket(ls);
    tunnelFailLine(ls->tunnel, ls->line);
}

static void expireConnection(local_idle_item_t *item)
{
    tcp_adapter_t *ls = item->userdata;
    item->userdata    = NULL;
    ls->idle_handle   = NULL;
    LOGW("%s: expired 1 tcp connection on FD:%x", adapterName(ls), wioGetFD(ls->io));
    tunnelFailLine(ls->tunnel, ls->line);
}

static void onReadEOF(wio_t *io)
{
    tcp_adapter_t *ls = weventGetUserdata(io);
    assert(ls->io == io);
    tunnelCancelFeedback(&ls->read_ready);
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

static void restartRead(void *userdata)
{
    tcp_adapter_t *ls = userdata;
    if (ls->read_paused || ls->starting || ls->io == NULL || wioHasReadEOF(ls->io) ||
        (ls->write_upstream && ! wioIsConnected(ls->io)) || ! tunnelCanSend(ls->tunnel, ls->line, ! ls->write_upstream))
        return;
    tcpAdapterApplyReadPreference(ls);
    discard wioRead(ls->io);
}

void tcpAdapterResumeRead(tcp_adapter_t *ls)
{
    if (! ls->read_paused)
        return;
    ls->read_paused = false;
    if (! tunnelFeedbackPending(&ls->read_ready))
        restartRead(ls);
}

void tcpAdapterOnRead(wio_t *io, sbuf_t *buf)
{
    tcp_adapter_t *ls   = weventGetUserdata(io);
    tunnel_t      *t    = ls->tunnel;
    line_t        *line = ls->line;
    assert(ls->io == io && sbufGetLength(buf) != 0);
    const bool upstream = ! ls->write_upstream;
    if (! tunnelCanSend(t, line, upstream))
    {
        // An earlier Finish may still be parked behind accepted writes.
        lineReuseBuffer(line, buf);
        wioPauseTcpRead(io);
        return;
    }
    tcpAdapterApplyReadPreference(ls);
    recordProgress(ls);
    if (! lineCallWithRefWithBuf(line, upstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload, t, buf) ||
        ! lineCanStartWork(line, t) || ls->io != io)
        return;

    // A decoder may need more wire input for credit even with decoded
    // bytes parked farther along this direction. Wait only at our handoff.
    // A yielded dispatcher cannot deliver the Pause this input may cause.
    if ((tunnelProducerShouldYield(line, upstream) || tunnelDispatchYielded()) &&
        tunnelNeighborPayloadBlocked(t, line, upstream) && ! tunnelFeedbackPending(&ls->read_ready))
    {
        if (! ls->read_paused)
            wioPauseTcpRead(io);
        const bool admitted =
            tunnelDecide(t, line, upstream, kTunnelDecisionWritable, false, &ls->read_ready, restartRead, ls);
        discard admitted; // Quiescence or close leaves reads stopped.
    }
}

static void releaseWritePause(void *userdata)
{
    tcp_adapter_t *ls = userdata;
    if (ls->io == NULL || ! ls->write_paused || ls->write_blocked || ! wioCheckWriteComplete(ls->io) ||
        ! tunnelCanSend(ls->tunnel, ls->line, ! ls->write_upstream))
        return;

    // Replay can include an empty record or renew the write gate.
    assert(! tunnelReceiverPayloadPending(ls->tunnel, ls->line, ls->write_upstream));
    ls->write_paused = false;
    if (ls->write_upstream)
        tunnelPrevDownstreamResume(ls->tunnel, ls->line);
    else
        tunnelNextUpstreamResume(ls->tunnel, ls->line);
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

    if (ls->write_blocked)
    {
        ls->write_blocked = false;
        if (ls->write_upstream)
            tunnelUnblockUpstreamPayload(t, line);
        else
            tunnelUnblockDownstreamPayload(t, line);
    }
    // A replay can reblock under the original Pause. The gate must open
    // even when the producer has already sealed the edge.
    if (ls->write_paused && tunnelCanSend(t, line, ! ls->write_upstream))
    {
        const bool admitted = tunnelDecide(
            t, line, ls->write_upstream, kTunnelDecisionInputDrained, false, &ls->resume, releaseWritePause, ls);
        discard admitted; // Quiescence or expiry leaves release to cleanup.
    }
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
        if (result != kWioWriteTerminal)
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

    ls->write_blocked = true;
    if (ls->write_upstream)
        tunnelBlockUpstreamPayload(ls->tunnel, ls->line);
    else
        tunnelBlockDownstreamPayload(ls->tunnel, ls->line);
    if (! ls->write_paused && tunnelCanSend(ls->tunnel, ls->line, ! ls->write_upstream))
    {
        ls->write_paused = true;
        if (ls->write_upstream)
            tunnelPrevDownstreamPause(ls->tunnel, ls->line);
        else
            tunnelNextUpstreamPause(ls->tunnel, ls->line);
    }
}

void tcpAdapterFinish(tcp_adapter_t *ls, bool linger, uint64_t max_discard_bytes)
{
    wio_t *io = ls->io;
    tunnelCancelFeedback(&ls->read_ready);
    tunnelCancelFeedback(&ls->resume);
    if (UNLIKELY(wioGetError(io) != 0))
    {
        tunnelFailLine(ls->tunnel, ls->line);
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
    if (linger && ! wioHasReadEOF(io) && ! wloopIsQuiescing(weventGetLoop(io)))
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
