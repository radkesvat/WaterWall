#pragma once

#include "fixtures/payload_gate.h"

/*
 * Both adapter fixtures include this file. Keep the grant alive across
 * source retirement and distinguish an empty WIO from completed WW input.
 */
typedef struct tcp_write_grant_s
{
    delivery_result_t result;
    unsigned          commits, settlements;
    bool              entered;
    bool              check_pause;
} tcp_write_grant_t;

static delivery_result_t commitWrite(void *context)
{
    tcp_write_grant_t *grant = context;
    twfRequire(grant->commits++ == 0 && ! grant->settlements, "TCP grant committed twice or after cancellation");
    return grant->result;
}

static void settleWrite(void *context, bool delivered)
{
    tcp_write_grant_t *grant = context;
    twfRequire(grant->settlements++ == 0 && (! delivered || grant->commits == 1) &&
                   ! progress_fixture->adapter_finishes && ! progress_fixture->retries,
               "grant settlement repeated or followed retry or Finish");
    if (grant->check_pause)
    {
        line_t *line = progress_fixture->line;
        twfRequire(writeHeld(line), "adapter released the producer before settling its final grant");
    }
    grant->entered = delivered;
}

static size_t queueWrite(line_t *line, const char *bytes, tcp_write_grant_t *grant)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufAppendBytesInPlace(buf, bytes, stringLength(bytes));
    const size_t                    cost     = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
    const tunnel_payload_delivery_t delivery = {.context = grant, .commit = commitWrite, .settle = settleWrite};
    bool                            accepted = false;
    twfRequire(tunnelSubmitPayload(neighbor, line, kWriteUpstream, buf, &accepted, &delivery) == kTunnelPayloadQueued &&
                   accepted && ! grant->commits && ! grant->settlements,
               "a write passed the gate before WIO progressed");
    return cost;
}

static void sendBytes(line_t *line, const char *bytes)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufAppendBytesInPlace(buf, bytes, stringLength(bytes));
    submit(line, buf);
}

typedef enum ordered_eof_mode_e
{
    kOrderedPeerFinish,
    kOrderedLocalClose,
    kOrderedWriteFirst,
    kOrderedStalled,
    kOrderedReblock,
    kOrderedTransfer,
    kOrderedRefusal,
    kOrderedGrantFailure,
    kOrderedWriteFailure,
    kOrderedReset,
    kOrderedIdle,
    kOrderedDeadline,
    kOrderedStop
} ordered_eof_mode_t;

static void readExactThenEOF(int peer, const char *expected)
{
    char         bytes[16];
    const size_t length   = stringLength(expected);
    size_t       received = 0;
    for (unsigned attempt = 0; attempt < 100; ++attempt)
    {
        struct pollfd ready = {.fd = peer, .events = POLLIN};
        if (poll(&ready, 1, 10) <= 0)
            continue;
        ssize_t count = recv(peer, bytes, sizeof(bytes), MSG_DONTWAIT);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            continue;
        if (count == 0)
        {
            twfRequire(received == length, "early EOF truncated an accepted write");
            return;
        }
        twfRequire(count > 0 && (size_t) count <= length - received &&
                       memoryEqual(bytes, expected + received, (size_t) count),
                   "EOF changed, duplicated or lost the output prefix");
        received += (size_t) count;
    }
    twfRequire(false, "peer never observed EOF");
}

static void queueReadEOF(tcp_progress_fixture_t *fixture)
{
    if (controlled_pair)
    {
        twfRequire(eof_fd == -1 && write(fixture->peer, "!", 1) == 1, "could not queue EOF marker");
        eof_fd = fixture->fd;
    }
    else
        twfRequire(shutdown(fixture->peer, SHUT_WR) == 0, "peer shutdown failed");
}

static input_result_t pacedRead(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t                 *buf = inputTake(input);
    tcp_progress_fixture_t *f = progress_fixture;
    twfRequire(t == neighbor && line == f->line && sbufGetLength(buf) == 1 && f->greeting_bytes < 2 &&
                   sbufReadUI8(buf) == (uint8_t) ("AB"[f->greeting_bytes]),
               "paced receive lost or reordered a byte");
    ++f->greeting_bytes;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static input_result_t closeOnRead(tunnel_t *t, line_t *line, input_t *input)
{
    discard pacedRead(t, line, input);
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static input_result_t abortOnRead(tunnel_t *t, line_t *line, input_t *input)
{
    discard pacedRead(t, line, input);
    tunnelFailLine(t, line);
    return kInputReady;
}

static void deliverClosingRead(void *userdata)
{
    tcp_progress_fixture_t *f   = userdata;
    sbuf_t                 *buf = bufferpoolGetSmallBuffer(f->env.pool);
    sbufAppendBytesInPlace(buf, "A", 1);
    wioHandleRead(f->io, buf);
    twfRequire(f->greeting_bytes == 1 && ! f->adapter_finishes && ! f->cleanups &&
                   (f->line->aborting || tunnelOutputSealed(adapter, f->line, ! kWriteUpstream)) &&
                   wioExists(f->env.loop, f->fd) && (wioGetEvents(f->io) & WW_READ),
               "peer close retired the adapter or changed the socket inside the read callback");
}

static void runClosingRead(bool abort_line)
{
    twfSetCase(abort_line ? "peer aborts a TCP read under pressure" : "peer closes during a TCP read");
    tcp_progress_fixture_t f;
    progressSetup(&f, false);
    if (kWriteUpstream)
        neighbor->fnPayloadD = abort_line ? abortOnRead : closeOnRead;
    else
        neighbor->fnPayloadU = abort_line ? abortOnRead : closeOnRead;
    wioSetCallBackRead(f.io, tcpAdapterOnRead);
    twfRequire(tcpAdapterStartRead(lineGetState(f.line, adapter)), "could not arm closing read");
    if (abort_line)
        pauseAdapter(f.line); // The last read can arrive after pressure. Abort must suppress its retry.
    wloopInvokeNormalCallback(f.env.loop, deliverClosingRead, &f);
    twfRequire(! lineIsAlive(f.line) && f.cleanups == 1 && f.aborts == abort_line &&
                   f.adapter_finishes == ! abort_line && progressSocketClosed(&f),
               "read close did not settle once at callback exit");
    progressTeardown(&f);
}

static void runOptimisticRead(bool eof)
{
    twfSetCase(eof ? "EOF can precede a late TCP hold check" : "one late TCP read parks without replaying its bytes");
    tcp_progress_fixture_t f;
    progressSetup(&f, false);
    line_t    *line = f.line;
    const bool up   = ! kWriteUpstream;
    if (up)
        neighbor->fnPayloadU = pacedRead;
    else
        neighbor->fnPayloadD = pacedRead;
    wioSetCallBackRead(f.io, tcpAdapterOnRead);
    twfRequire(tcpAdapterStartRead(lineGetState(line, adapter)), "could not arm optimistic reads");
    tunnelHoldInput(neighbor, line, up);
    twfRequire(tunnelConsumerPaused(adapter, line, up) && (wioGetEvents(f.io) & WW_READ) &&
                   ! tunnelRetryPending(adapter, line, up),
               "pressure changed an idle socket");
    if (eof)
    {
        queueReadEOF(&f);
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! lineIsAlive(line) && ! f.aborts && ! f.greeting_bytes && f.finishes == 1,
                   "an idle hold prevented EOF settlement");
    }
    else
    {
        twfRequire(write(f.peer, "A", 1) == 1, "could not feed the first read");
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! (wioGetEvents(f.io) & WW_READ) && tunnelRetryPending(adapter, line, up) &&
                       lineQueuedCost(line, up).bytes == 1 && linePayloadParked(line, up),
                   "the optimistic handoff lost the byte or failed to stop subsequent reads");
        twfRequire(write(f.peer, "B", 1) == 1, "could not feed the next read");
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! f.greeting_bytes && lineQueuedCost(line, up).bytes == 1, "a second read entered the paused line");
        tunnelReleaseInput(neighbor, line, up);
        twfRequire(f.greeting_bytes == 1 && ! tunnelRetryPending(adapter, line, up) && (wioGetEvents(f.io) & WW_READ),
                   "release did not drain A before restarting TCP");
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(f.greeting_bytes == 2 && ! lineQueuedPayloadCount(line, up), "read restart lost B or repeated A");
    }
    progressTeardown(&f);
}

#ifdef TCP_PAUSE_TEST_LISTENER
static input_result_t acceptWaitingHandshake(tunnel_t *t, line_t *line, input_t *incoming)
{
    discard pacedRead(t, line, incoming);
    if (progress_fixture->greeting_bytes != 1)
        return kInputReady;
    // Completing a reverse handshake during replay replaces the input
    // hold with the wait for a peer. Reads stay paused throughout.
    lineSetWatchEOFWhilePaused(line, true);
    tunnelHoldPressure(t, line, true);
    return kInputReady;
}

static void runLateEOFWatch(bool unread)
{
    twfSetCase(unread ? "a late EOF watch keeps unread data ahead of FIN"
                      : "a reverse handshake completed during an existing hold still observes idle EOF");
    tcp_progress_fixture_t f;
    progressSetup(&f, false);
    line_t *line         = f.line;
    neighbor->fnPayloadU = acceptWaitingHandshake;
    twfRequire(tcpAdapterStartRead(lineGetState(line, adapter)), "could not start listener read");
    tunnelHoldUpstreamInput(neighbor, line);
    twfRequire(write(f.peer, "A", 1) == 1, "could not feed the handshake");
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! f.greeting_bytes && ! (wioGetEvents(f.io) & WW_READ) && tunnelRetryPending(adapter, line, true),
               "a held handshake did not park the listener");
    // A match in the same turn can withdraw a request before the retry.
    wloopEnterOperation();
    lineSetWatchEOFWhilePaused(line, true);
    lineSetWatchEOFWhilePaused(line, false);
    wloopLeaveOperation(f.env.loop);
    twfRequire(! (wioGetEvents(f.io) & WW_READ) && tunnelRetryPending(adapter, line, true),
               "a withdrawn watch restarted the held listener");
    tunnelReleaseUpstreamInput(neighbor, line);
    twfRequire(f.greeting_bytes == 1 && tunnelConsumerPaused(adapter, line, true),
               "replay lost the handshake or the wait for a peer");
    if (unread)
        twfRequire(write(f.peer, "B", 1) == 1, "could not queue application data");
    // MSG_PEEK must see real socket EOF. The controlled marker is data.
    twfRequire(__real_shutdown(f.peer, SHUT_WR) == 0, "could not close the peer");
    discard wloopProcessEvents(f.env.loop, 0);
    if (unread)
    {
        twfRequire(lineCanStartWork(line, adapter) && f.greeting_bytes == 1 && ! (wioGetEvents(f.io) & WW_READ) &&
                       tunnelRetryPending(adapter, line, true),
                   "the EOF watch consumed an unread byte or left read interest armed");
        lineSetWatchEOFWhilePaused(line, false);
        tunnelReleaseUpstreamInput(neighbor, line);
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(f.greeting_bytes == 2, "read restart lost the byte before FIN");
        discard wloopProcessEvents(f.env.loop, 0);
    }
    twfRequire(! lineIsAlive(line) && ! f.aborts && f.finishes == 1,
               "the listener ignored EOF while the accepted handshake waited for a peer");
    progressTeardown(&f);
}
#endif

typedef enum
{
    kReadGateFirst,
    kReadResumeFirst,
    kReadSocketLost,
    kReadTransparentGate
} paced_read_t;

/* Leave the first handoff queued without applying producer pressure.
 * The following WIO read is a new root, never nested in that receiver. */
static void queueEarlierRead(void *userdata)
{
    tcp_progress_fixture_t *f = userdata;
    sbuf_t                 *buf = bufferpoolGetSmallBuffer(f->env.pool);
    sbufAppendBytesInPlace(buf, "A", 1);
    if (kWriteUpstream)
        tunnelPrevDownstreamPayload(adapter, f->line, buf);
    else
        tunnelNextUpstreamPayload(adapter, f->line, buf);
}

static void busyReadReceiver(void *userdata)
{
    tcp_progress_fixture_t *f = progress_fixture;
    twfSubmitWhileBusy(NULL, neighbor, f->line, ! kWriteUpstream, queueEarlierRead, f);
    twfRequire((wioGetEvents(f->io) & WW_READ) && ! tunnelConsumerPaused(adapter, f->line, ! kWriteUpstream),
               "premature read hold");
    sbuf_t *buf = bufferpoolGetSmallBuffer(f->env.pool);
    sbufAppendBytesInPlace(buf, "B", 1);
    wioHandleRead(f->io, buf);
    twfRequire(! (wioGetEvents(f->io) & WW_READ) && tunnelRetryPending(adapter, f->line, ! kWriteUpstream),
               "queued reads did not stop at half capacity");
    twfParkPayload(userdata, neighbor, f->line, ! kWriteUpstream);
}

static void runPacedRead(paced_read_t mode)
{
    twfSetCase("TCP read pacing respects a busy receiver, producer pressure and pending EOF");
    tcp_progress_fixture_t f;
    const bool             with_resolver = mode == kReadTransparentGate;
    progressSetup(&f, with_resolver);
    line_t *line = f.line;
#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnPayloadU = pacedRead;
    twfRequire(wioRead(f.io) == 0, "could not start listener read");
#else
    neighbor->fnPayloadD = pacedRead;
    if (with_resolver)
    {
        // After stream selection, the real resolver only forwards.
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(line), "127.0.0.1", 443, IP_PROTO_TCP),
                   "invalid paced read destination");
        tunnelNextUpstreamInit(neighbor, line);
        twfRequire(tunnelIsTransparentForLine(f.resolver, line), "resolver still processes incoming bytes");
    }
    wioSetCallBackConnect(f.io, tcpconnectorOnOutBoundConnected);
    wioConnectCallBack(f.io);
#endif
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {.bytes = 4, .charge = kLinePayloadLimit});
    twfRequire(lineTryRebindBudget(neighbor, line, ! kWriteUpstream, &budget, SIZE_MAX), "cannot bind read budget");
    twf_payload_gate_t gate = {0};
    wloopInvokeNormalCallback(f.env.loop, busyReadReceiver, &gate);
    twfRequire(lineQueuedCost(line, ! kWriteUpstream).bytes == 2 && ! f.greeting_bytes &&
                   ! (wioGetEvents(f.io) & WW_READ),
               "TCP failed to pace at half capacity at its first consumer");
    twfRequire(tunnelRetryPending(adapter, line, ! kWriteUpstream), "capacity stall lost its wake");
    if (mode == kReadSocketLost)
    {
        expectSocketFailure(f.io, ECONNRESET);
        wioCloseWithError(f.io, ECONNRESET);
        twfRequire(! lineIsAlive(line) && f.aborts == 1 && ! f.greeting_bytes, "socket loss left a paced read live");
        progressTeardown(&f);
        return;
    }
    sendBytes(line, "R");
    char reply;
    twfRequire(read(f.peer, &reply, 1) == 1 && reply == 'R', "read hold stalled the opposite writer");
    queueReadEOF(&f);
    if (mode == kReadGateFirst)
    {
        pauseAdapter(line); // Let the writes enter while retaining pressure.
        twfRequire(f.greeting_bytes == 2 && ! (wioGetEvents(f.io) & WW_READ), "replay cleared consumer pressure");
    }
    wloopEnterOperation();
    twfReleasePayload(&gate);
    if (mode == kReadResumeFirst)
        twfRequire(! f.greeting_bytes && ! (wioGetEvents(f.io) & WW_READ), "release overtook queued reads");
    wloopLeaveOperation(f.env.loop);
    twfRequire((wioGetEvents(f.io) & WW_READ) && ! tunnelRetryPending(adapter, line, ! kWriteUpstream),
               "read did not restart after both holds cleared");
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.greeting_bytes == 2 && ! lineIsAlive(line) && ! f.aborts && f.finishes == 1,
               "restarting reads lost the pending EOF or the admitted prefix");
    progressTeardown(&f);
}

static struct
{
    tcp_write_grant_t data, empty;
    size_t            charge;
    bool              short_last;
} pressure;

static void stagePressureSuffix(line_t *line)
{
    pressure.charge = queueWrite(line, pressure.short_last ? "BC" : "B", &pressure.data);
    if (! pressure.short_last)
        pressure.charge += queueWrite(line, "", &pressure.empty);
}

static input_result_t queueBeforePause(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == neighbor && line == progress_fixture->line, "wrong pressure batch");
    lineReuseBuffer(line, buf);
    sendBytes(line, "A");
    stagePressureSuffix(line);
    twfRequire(wioCheckWriteComplete(progress_fixture->io) && ! tunnelInputHeld(adapter, line, kWriteUpstream),
               "the first record entered before its reversal batch returned");
    return kInputReady;
}

static void finishAfterRelease(tunnel_t *t, line_t *line)
{
    tcp_progress_fixture_t *f = progress_fixture;
    twfRequire(t == neighbor && f->retries++ == 0 && tunnelWrite(t, line, kWriteUpstream) == kTunnelFlowProceed &&
                   pressure.data.entered && (pressure.short_last || pressure.empty.entered) &&
                   wioCheckWriteComplete(f->io) && ! tunnelReceiverPayloadPending(adapter, line, kWriteUpstream),
               "release overtook input or WIO");
    sendBytes(line, pressure.short_last ? "D" : "C");
    finishLine(line);
}

static void runYieldedPressure(bool queued_first, bool short_last)
{
    twfSetCase(queued_first ? "a queued write parks at an immediate hold"
                            : "a write submitted during pressure stays in WW");
    tcp_progress_fixture_t f;
    line_t                *line = createQueuedLine(&f);
    pressure.data = pressure.empty = (tcp_write_grant_t) {.result = kDeliveryAccept, .check_pause = true};
    pressure.short_last            = short_last;
#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnPayloadU = queueBeforePause;
#else
    neighbor->fnPayloadD = queueBeforePause;
#endif
    twf_adapter_yield_t pending;
    twfAdapterYieldStart(&pending, kTunnelDispatchQuantum - queued_first);
    if (queued_first)
    {
        sbuf_t *trigger = bufferpoolGetSmallBuffer(f.env.pool);
        if (kWriteUpstream)
            tunnelPrevDownstreamPayload(adapter, line, trigger);
        else
            tunnelNextUpstreamPayload(adapter, line, trigger);
    }
    else
    {
        sendBytes(line, "A");
        twfRequire(writeHeld(line), "the producer missed immediate pressure before submitting the suffix");
        stagePressureSuffix(line);
        blocked_write_fd = f.fd;
    }
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(writeHeld(line) && tunnelInputHeld(adapter, line, kWriteUpstream) && wioGetWriteBufSize(f.io) == 1 &&
                   lineQueuedCost(line, kWriteUpstream).charge == pressure.charge && ! pressure.data.commits &&
                   ! pressure.empty.commits,
               "worker yield lost the original charge, grant or input gate");
    twfAdapterYieldFinish(&pending);
    awaitWrite(line, finishAfterRelease);
    blocked_write_fd = f.fd;
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(writeHeld(line) && ! pressure.data.commits && ! lineRunnableEventCount(line),
               "Pause did not leave the suffix parked");

    twfAdapterYieldStart(&pending, kTunnelDispatchQuantum);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(wioCheckWriteComplete(f.io) && tunnelInputReleasing(adapter, line, kWriteUpstream) &&
                   ! tunnelInputHeld(adapter, line, kWriteUpstream) && writeHeld(line) && ! f.retries &&
                   ! pressure.data.commits,
               "WIO drain released the producer ahead of runnable input");
    twfAdapterYieldFinish(&pending);
    if (short_last)
        short_write_fd = f.fd;
    discard wloopProcessEvents(f.env.loop, 0);
    if (short_last)
    {
        twfRequire(pressure.data.entered && ! lineQueuedPayloadCount(line, kWriteUpstream) &&
                       wioGetWriteBufSize(f.io) == 1 && ! f.retries &&
                       tunnelConsumerPaused(neighbor, line, kWriteUpstream) &&
                       tunnelInputHeld(adapter, line, kWriteUpstream),
                   "the final short replay lost the original Pause");
        discard wloopProcessEvents(f.env.loop, 0);
    }
    twfRequire(pressure.data.settlements == 1 && pressure.empty.settlements == ! short_last && f.retries == 1 &&
                   f.cleanups == 1 && ! f.aborts && progressSocketClosed(&f),
               "pressure release lost a grant or callback");
    readExactThenEOF(f.peer, short_last ? "ABCD" : "ABC");
    progressTeardown(&f);
}

#ifndef TCP_PAUSE_TEST_LISTENER
static int  diagnostic_fd = -1;
static bool confirmed_shutdown;

bool __real_tcpSocketPeerHasWriteShutdown(int fd);
bool __wrap_tcpSocketPeerHasWriteShutdown(int fd);
bool __wrap_tcpSocketPeerHasWriteShutdown(int fd)
{
    if (fd != diagnostic_fd)
        return __real_tcpSocketPeerHasWriteShutdown(fd);
    diagnostic_fd = -1;
    return confirmed_shutdown;
}
#endif

static void runEmptyReceiveEOF(bool confirmed)
{
    twfSetCase("clean EOF with no input closes immediately and publishes only confirmed shutdown");
    tcp_progress_fixture_t f;
    progressSetup(&f, false);
    configureCloseFixture(&f, true);
    lineMarkFallback(f.line);
#ifndef TCP_PAUSE_TEST_LISTENER
    diagnostic_fd      = f.fd;
    confirmed_shutdown = confirmed;
    wioSetPeerWriteShutdownDetection(f.io, true);
#endif
    wioSetCallBackRead(f.io, tcpAdapterOnRead);
    twfRequire(wioRead(f.io) == 0, "could not arm EOF receive");
    queueReadEOF(&f);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! lineIsAlive(f.line) && progressSocketClosed(&f) && f.cleanups == 1 && ! f.aborts &&
                   f.adapter_finishes == 1 && f.finishes == 1 && f.peer_shutdown_at_finish == confirmed &&
                   ! controlled_shutdowns && ! localidletableGetItemCount(f.tables[0]),
               "EOF waited for a nonexistent write, lingered or sent Finish before the diagnostic");
#ifndef TCP_PAUSE_TEST_LISTENER
    twfRequire(diagnostic_fd == -1, "connector skipped fallback shutdown detection");
#endif
    readExactThenEOF(f.peer, "");
    progressTeardown(&f);
}

static void runOrderedEOF(ordered_eof_mode_t mode, bool loopback)
{
    static const char *const names[] = {
        [kOrderedPeerFinish]   = "one poll delivers EOF and write completion with B and Finish parked",
        [kOrderedLocalClose]   = "EOF seals future writes and preserves accepted empty input",
        [kOrderedWriteFirst]   = "read EOF after completion and before replay",
        [kOrderedStalled]      = "read EOF survives stalled write turns",
        [kOrderedReblock]      = "replay reblocks with another accepted write before Finish",
        [kOrderedTransfer]     = "only the final WIO suffix transfers to an independent drain",
        [kOrderedRefusal]      = "refused flush leaves the last WIO suffix attached",
        [kOrderedGrantFailure] = "lost grant aborts before parked Finish",
        [kOrderedWriteFailure] = "failed write after EOF aborts but preserves grant settlement",
        [kOrderedReset]        = "reset after read EOF cancels replay",
        [kOrderedIdle]         = "adapter expiry in the gap cancels replay",
        [kOrderedDeadline]     = "original closing deadline prevents a late commit after EOF",
        [kOrderedStop]         = "worker shutdown in the gap cancels replay"};
    twfSetCase(names[mode]);
    int sockets[2];
    if (loopback)
        makeCloseLoopbackSockets(sockets);
    else
        twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0, "could not open EOF pair");
    tcp_progress_fixture_t fixture;
    progressSetupWithSockets(&fixture, false, sockets);
    wloop_t          *loop = fixture.env.loop;
    line_t           *line = fixture.line;
    wio_t            *io   = fixture.io;
    adapter_lstate_t *ls   = lineGetState(line, adapter);
    twfRequire(wloopPrepareWakeup(loop), "could not arm EOF fixture wake");
#ifndef TCP_PAUSE_TEST_LISTENER
    // Both results must preserve accepted uploads. A confirmed backend
    // half-close marks the other end without lingering on this socket.
    const bool diagnostic = ! loopback && (mode == kOrderedTransfer || mode == kOrderedLocalClose);
    if (diagnostic)
    {
        diagnostic_fd      = fixture.fd;
        confirmed_shutdown = mode == kOrderedTransfer;
        lineMarkFallback(line);
        wioSetPeerWriteShutdownDetection(io, true);
    }
#endif
    wioSetCallBackRead(io, tcpAdapterOnRead);
    twfRequire(io->read_eof_cb != NULL && wioRead(io) == 0, "adapter did not register EOF before reading");

    tcp_write_grant_t grant      = {.result = mode == kOrderedGrantFailure ? kDeliveryFailLine : kDeliveryAccept};
    tcp_write_grant_t extra      = {.result = kDeliveryAccept};
    const bool        local      = mode == kOrderedLocalClose;
    const bool        reblock    = mode == kOrderedReblock;
    const bool        last_short = mode == kOrderedTransfer || mode == kOrderedRefusal;
    const bool        partial    = reblock || last_short;
    blocked_write_fd             = fixture.fd;
    sendBytes(line, "A");
    size_t charge = queueWrite(line, partial ? "BC" : "B", &grant);
    if (local || reblock)
        charge += queueWrite(line, reblock ? "D" : "", &extra);
    twfRequire(tunnelInputHeld(adapter, line, kWriteUpstream) && writeHeld(line) && wioGetWriteBufSize(io) == 1 &&
                   write_queue_size(&io->write_queue) == 1 && lineQueuedCost(line, kWriteUpstream).charge == charge &&
                   lineQueuedPayloadCount(line, kWriteUpstream) == (local || reblock ? 2U : 1U),
               "EOF fixture failed to separate WW and WIO ownership");
    if (! local)
        finishLine(line);
    const uint64_t deadline = twfCloseDeadlineMS(line);
    twfRequire(! fixture.adapter_finishes && lineTunnelIsAttached(line, adapter) &&
                   (local ? deadline == 0 : deadline != 0),
               "Finish overtook B or was left without a deadline");

    twf_adapter_yield_t pending;
    twfAdapterYieldStart(&pending, kTunnelDispatchQuantum);
    if (mode != kOrderedWriteFirst)
    {
        queueReadEOF(&fixture);
        for (unsigned i = 0; i < 100 && (wioGetREvents(io) & WW_RDWR) != WW_RDWR; ++i)
            twfRequire(iowatcherPollEvents(loop, 1) >= 0, "failed to capture EOF readiness");
        twfRequire(io->pending && (wioGetREvents(io) & WW_RDWR) == WW_RDWR,
                   "both EOF and completion must be ready before dispatch");
    }
    if (mode == kOrderedStalled)
        blocked_write_fd = fixture.fd;
    discard wloopProcessEvents(loop, 0);
    twfRequire(wioExists(loop, fixture.fd) && ls->io == io && ! wioIsDraining(io) &&
                   wioHasReadEOF(io) == (mode != kOrderedWriteFirst) && ! grant.commits && ! grant.settlements &&
                   ! fixture.retries && ! fixture.adapter_finishes && lineHasCloseDeadline(line) &&
                   (local || twfCloseDeadlineMS(line) == deadline),
               "EOF or a worker yield released the attached socket before replay");
#ifndef TCP_PAUSE_TEST_LISTENER
    if (diagnostic)
        twfRequire(diagnostic_fd == -1 && lineHasPeerWriteShutdown(line) == confirmed_shutdown &&
                       wioHasPeerWriteShutdown(io) == confirmed_shutdown,
                   "backend diagnosis was lost, repeated or marked an unconfirmed half-close");
#endif
    if (mode == kOrderedStalled)
        twfRequire(wioGetWriteBufSize(io) == 1 && tunnelInputHeld(adapter, line, kWriteUpstream),
                   "a stalled write released replay");
    else
        twfRequire(wioCheckWriteComplete(io) && ! tunnelInputHeld(adapter, line, kWriteUpstream) &&
                       lineRunnableEventCount(line) && tunnelReceiverPayloadPending(adapter, line, kWriteUpstream),
                   "a drained socket lost the runnable B");
    twfAdapterYieldFinish(&pending);

    if (mode == kOrderedWriteFirst)
        queueReadEOF(&fixture);
    else
        twfRequire(! (wioGetEvents(io) & WW_READ) && io->read_eof_cb == NULL && wioRead(io) != 0,
                   "the consumed EOF registration allowed a second read");
    if (mode == kOrderedStalled)
    {
        blocked_write_fd = fixture.fd;
        discard wloopProcessEvents(loop, 0);
        twfRequire(wioGetWriteBufSize(io) == 1 && ! grant.commits && ! fixture.adapter_finishes,
                   "another stalled turn lost the ordered input");
    }
    if (local)
    {
        sbuf_t *late = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufAppendBytesInPlace(late, "C", 1);
        twfRequire(tunnelSubmitPayload(neighbor, line, kWriteUpstream, late, NULL, NULL) == kTunnelPayloadRefused,
                   "return after local EOF entered the sealed adapter");
    }
    if (partial)
        short_write_fd = fixture.fd;
    if (mode == kOrderedRefusal)
        refuse_flush = true;
    if (mode == kOrderedWriteFailure)
    {
        observed_write_fd   = fixture.fd;
        observed_send_count = 0;
        fail_send_number    = 1;
    }
    if (mode == kOrderedReset)
        wioCloseWithError(io, ECONNRESET);
    if (mode == kOrderedIdle)
    {
        localidletableTestSetNowMS(fixture.tables[0], ls->idle_handle->expire_at_ms);
        localidletableTestRunExpiry(fixture.tables[0]);
    }
    if (mode == kOrderedDeadline)
        test_clock_us = deadline * 1000;
    if (mode == kOrderedStop)
    {
        wloopBeginQuiesce(loop);
        tunnelDispatchQuiesce(&fixture.env.worker);
        localidletableQuiesce(fixture.tables[0]);
        wloopQuiesceNormalWork(loop);
        tunnelDispatchDrain(&fixture.env.worker);
    }
    else
        discard wloopProcessEvents(loop, 0);
    test_clock_us     = 0;
    observed_write_fd = -1;
    if (reblock)
        twfRequire(lineIsAlive(line) && grant.entered && ! extra.commits && wioGetWriteBufSize(io) == 1 &&
                       tunnelInputHeld(adapter, line, kWriteUpstream) && ! fixture.adapter_finishes,
                   "second short write failed to park the remaining suffix");
    if (last_short)
        twfRequire(! refuse_flush && wioExists(loop, fixture.fd) && wioGetWriteBufSize(io) == 1 &&
                       (mode == kOrderedRefusal ? tunnelFinishIsDeferred(adapter, line) && ! wioIsDraining(io)
                                                : ! lineIsAlive(line) && wioIsDraining(io)),
                   "final short write lost its attached or independent owner");
    for (unsigned i = 0; i < 32 && ! progressSocketClosed(&fixture); ++i)
        discard wloopProcessEvents(loop, 0);
    const bool failed = mode >= kOrderedGrantFailure;
    twfRequire(! lineIsAlive(line) && progressSocketClosed(&fixture) && fixture.cleanups == 1 &&
                   fixture.aborts == failed && fixture.adapter_finishes == ! failed && fixture.finishes == local &&
                   ! fixture.retries && ! lineHasCloseDeadline(line) && ! localidletableGetItemCount(fixture.tables[0]),
               "ordered EOF left a line, idle item, duplicate completion or reflected callback");
    twfRequire(grant.commits == (mode <= kOrderedWriteFailure) && grant.settlements == 1 &&
                   grant.entered == (! failed || mode == kOrderedWriteFailure) &&
                   extra.settlements == (local || reblock) && extra.entered == (local || reblock),
               "ordered EOF failed grant settlement");
    readExactThenEOF(fixture.peer, failed ? "A" : reblock ? "ABCD" : last_short ? "ABC" : "AB");
    progressTeardown(&fixture);
}

static void completeWriteAtDeadline(wio_t *io)
{
    line_t *line = progress_fixture->line;
    twfRequire(wioCheckWriteComplete(io) && test_clock_us / 1000 + 1 == twfCloseDeadlineMS(line),
               "expected WIO to send A before expiry");
    // The send has completed. Its progress callback starts at the deadline,
    // before the worker can sweep the line or give B a dispatch turn.
    test_clock_us = twfCloseDeadlineMS(line) * 1000;
    wioSetCallBackWrite(io, tcpAdapterOnWriteComplete);
    wloopInvokeWriteCallback(io);
    twfRequire(line->aborting && tunnelInputHeld(adapter, line, kWriteUpstream),
               "expired write progress reopened the adapter input");
}

static void runWriteWakeDeadline(void)
{
    twfSetCase("a completed socket write survives expiry but its progress wake cannot release B");
    tcp_progress_fixture_t f;
    test_clock_us = __real_getHRTimeUs();
    progressSetup(&f, false);
    GSTATE.line_close_timeout_ms = 25;
    blocked_write_fd             = f.fd;
    sendBytes(f.line, "A");
    tcp_write_grant_t grant = {.result = kDeliveryAccept};
    queueWrite(f.line, "B", &grant);
    finishLine(f.line);
    twfRequire(twfCloseDeadlineMS(f.line) == test_clock_us / 1000 + 25 &&
                   wioGetCallBackWrite(f.io) == tcpAdapterOnWriteComplete,
               "parked Finish lost the write wake or the closing deadline");
    wioSetCallBackWrite(f.io, completeWriteAtDeadline);
    test_clock_us = (twfCloseDeadlineMS(f.line) - 1) * 1000;
    discard wloopProcessEvents(f.env.loop, 0);
    test_clock_us = 0;
    twfRequire(! lineIsAlive(f.line) && progressSocketClosed(&f) && f.cleanups == 1 && f.aborts == 1 &&
                   ! f.adapter_finishes && ! f.retries && ! grant.commits && ! grant.entered && grant.settlements == 1,
               "expired write wake committed B or completed Finish");
    readExactThenEOF(f.peer, "A");
    progressTeardown(&f);
}

static input_result_t activityRead(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == neighbor && sbufGetLength(buf) == 1 && sbufReadUI8(buf) == 'R',
               "read activity changed the inbound byte");
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void advanceActivityClock(tcp_progress_fixture_t *fixture)
{
    test_clock_us += 1000000;
    wloopUpdateTime(fixture->env.loop);
}

static void runWriteActivity(void)
{
    twfSetCase("inactivity changes only on positive TCP read and write progress");
    tcp_progress_fixture_t fixture;
    test_clock_us = __real_getHRTimeUs();
    progressSetup(&fixture, false);
    adapter_lstate_t  *ls      = lineGetState(fixture.line, adapter);
    local_idle_item_t *item    = ls->idle_handle;
    const uint64_t     initial = item->expire_at_ms;
    advanceActivityClock(&fixture);
    blocked_write_fd = fixture.fd;
    sendBytes(fixture.line, "ABCD");
    twfRequire(item->expire_at_ms == initial && wioGetWriteBufSize(fixture.io) == 4,
               "a stalled direct write refreshed inactivity");
    advanceActivityClock(&fixture);
    blocked_write_fd = fixture.fd;
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(item->expire_at_ms == initial && wioGetWriteBufSize(fixture.io) == 4,
               "write readiness refreshed inactivity without progress");

    advanceActivityClock(&fixture);
    short_write_fd = fixture.fd;
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(item->expire_at_ms == test_clock_us / 1000 + ls->active_idle_timeout_ms &&
                   wioGetWriteBufSize(fixture.io) == 3 && writeHeld(fixture.line),
               "positive partial write did not refresh inactivity or released Pause");
    advanceActivityClock(&fixture);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(item->expire_at_ms == test_clock_us / 1000 + ls->active_idle_timeout_ms &&
                   wioCheckWriteComplete(fixture.io) && ! writeHeld(fixture.line),
               "WIO completion did not extend the active deadline");
    advanceActivityClock(&fixture);
    sendBytes(fixture.line, "E");
    const uint64_t direct = test_clock_us / 1000 + ls->active_idle_timeout_ms;
    twfRequire(item->expire_at_ms == direct, "a successful direct write missed its inactivity refresh");
    advanceActivityClock(&fixture);
    sendBytes(fixture.line, "");
    twfRequire(item->expire_at_ms == direct, "an empty stream write refreshed inactivity");
    if (kWriteUpstream)
        neighbor->fnPayloadD = activityRead;
    else
        neighbor->fnPayloadU = activityRead;
    wioSetCallBackRead(fixture.io, tcpAdapterOnRead);
    twfRequire(wioRead(fixture.io) == 0 && write(fixture.peer, "R", 1) == 1, "read activity setup failed");
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(item->expire_at_ms == test_clock_us / 1000 + ls->active_idle_timeout_ms,
               "positive read missed its inactivity refresh");
    finishLine(fixture.line);
    readExactThenEOF(fixture.peer, "ABCDE");
    progressTeardown(&fixture);
    test_clock_us = 0;
}

static void runSplitResponse(bool linger_enabled)
{
    twfSetCase("confirmed fallback sends every byte across WW and WIO before one FIN");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, linger_enabled);
    line_t *line = fixture.line;
    lineMarkFallback(line);
    lineMarkPeerWriteShutdown(line);
    scripted.fd       = fixture.fd;
    scripted.accepted = 0;
    scripted.sends = scripted.shutdowns = 0;
    size_t charge[2];
    wloopEnterOperation();
    for (unsigned n = 0; n < 2; ++n)
    {
        sbuf_t *buf = twfTrackAcquired(sbufCreate(kResponseHalf));
        for (size_t i = 0; i < kResponseHalf; ++i)
            sbufGetMutablePtr(buf)[i] = (uint8_t) (i * 13 + n);
        sbufSetLength(buf, kResponseHalf);
        charge[n] = sbufGetQueueCharge(buf);
        submit(line, buf);
    }
    twfRequire(scripted.sends == 1 && scripted.accepted == kFirstWrite && ! scripted.shutdowns &&
                   wioGetWriteBufSize(fixture.io) == kResponseHalf - kFirstWrite &&
                   wioGetWriteCharge(fixture.io) == charge[0] &&
                   lineQueuedCost(line, kWriteUpstream).bytes == kResponseHalf &&
                   lineQueuedCost(line, kWriteUpstream).charge == charge[1] + tunnelQueuedEventSize(),
               "fallback split failed to retain the WIO and WW portions separately");
    twfRequire(writeHeld(line), "the stalled split did not publish pressure");
    finishLine(line);
    twfRequire(! fixture.adapter_finishes && lineHasCloseDeadline(line) && ! fixture.retries &&
                   line->backlog_count == 2 &&
                   lineQueuedCost(line, kWriteUpstream).charge == charge[1] + tunnelQueuedEventSize(),
               "fallback Finish overtook response output or retained an obsolete hold");
    wloopLeaveOperation(fixture.env.loop);
    twf_adapter_yield_t pending;
    twfAdapterYieldStart(&pending, kTunnelDispatchQuantum);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(scripted.sends == 2 && scripted.accepted == kResponseHalf && ! scripted.shutdowns &&
                   lineTunnelIsAttached(line, adapter) && wioCheckWriteComplete(fixture.io) &&
                   tunnelReceiverPayloadPending(adapter, line, kWriteUpstream),
               "first drain released the socket before the last response Payload");
    twfAdapterYieldFinish(&pending);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(scripted.sends == 3 && ! scripted.shutdowns && ! lineIsAlive(line) && fixture.adapter_finishes == 1 &&
                   fixture.cleanups == 1 && ! fixture.aborts && wioGetWriteBufSize(fixture.io) == kResponseHalf - 1 &&
                   wioGetWriteCharge(fixture.io) == charge[1] && localidletableGetItemCount(fixture.tables[0]) == 1,
               "fallback linger did not own exactly the last remainder");
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(scripted.sends == 4 && scripted.shutdowns == 1 && ! fixture.retries && ! fixture.finishes,
               "fallback did not issue exactly one FIN after both drains");
    scripted.fd = -1;
    twfRequire(write(fixture.peer, "late", 4) == 4, "peer could not send late bytes");
    discard wloopProcessEvents(fixture.env.loop, 0);
    queueReadEOF(&fixture);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(progressSocketClosed(&fixture) && ! localidletableGetItemCount(fixture.tables[0]),
               "fallback linger outlived peer EOF");
    progressTeardown(&fixture);
}

static void runBulkReplay(bool expiry)
{
    twfSetCase(expiry ? "slow active TCP writes cannot extend the line deadline"
                      : "four one-MiB buffers survive slow replay after producer Finish");
    tcp_progress_fixture_t f;
    test_clock_us = __real_getHRTimeUs();
    progressSetup(&f, false);
    GSTATE.line_close_timeout_ms = expiry ? 90000 : 150000;
    line_t           *line       = f.line;
    adapter_lstate_t *ls         = lineGetState(line, adapter);
    wioSetCallBackRead(f.io, tcpAdapterOnRead);
    twfRequire(wioRead(f.io) == 0, "bulk EOF registration");
    blocked_write_fd = f.fd;
    sendBytes(line, "P");
    twfRequire(writeHeld(line), "bulk upload missed its initial hold");
    size_t stored = 0;
    for (unsigned n = 0; n < 4; ++n)
    {
        sbuf_t *buf = twfTrackAcquired(sbufCreate(kBulkRecord));
        sbufSetLength(buf, kBulkRecord);
        memorySet(sbufGetMutablePtr(buf), 'A' + n, kBulkRecord);
        stored += sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
        submit(line, buf);
    }
    finishLine(line);
    const uint64_t deadline = twfCloseDeadlineMS(line);
    twfRequire(lineQueuedPayloadCount(line, kWriteUpstream) == 4 && line->backlog_count == 5 &&
                   lineQueuedCost(line, kWriteUpstream).charge == stored &&
                   lineQueuedCost(line, kWriteUpstream).bytes == 4 * kBulkRecord &&
                   deadline == test_clock_us / 1000 + GSTATE.line_close_timeout_ms,
               "bulk Finish lost a parked record or its original deadline");
    twf_adapter_yield_t pending;
    twfAdapterYieldStart(&pending, kTunnelDispatchQuantum);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(wioCheckWriteComplete(f.io) && ! f.adapter_finishes && lineQueuedPayloadCount(line, kWriteUpstream) == 4,
               "the empty WIO retired before queued data");
    twfAdapterYieldFinish(&pending);
    bulk.fd       = f.fd;
    bulk.accepted = 0;
    queueReadEOF(&f);
    for (unsigned turn = 0; turn < 150 && ! progressSocketClosed(&f); ++turn)
    {
        advanceActivityClock(&f);
        const size_t before = bulk.accepted;
        discard      wloopProcessEvents(f.env.loop, 0);
        if (! lineIsAlive(line))
            continue;
        twfRequire(twfCloseDeadlineMS(line) == deadline && ! f.adapter_finishes && ! f.retries && wioHasReadEOF(f.io) &&
                       ! wioIsDraining(f.io),
                   "slow progress extended the deadline or transferred output early");
        if (bulk.accepted > before)
            twfRequire(ls->idle_handle->expire_at_ms == test_clock_us / 1000 + ls->active_idle_timeout_ms,
                       "attached output missed positive write activity");
    }
    bulk.fd       = -1;
    test_clock_us = 0;
    twfRequire(! lineIsAlive(line) && progressSocketClosed(&f) && f.aborts == expiry &&
                   f.adapter_finishes == ! expiry && ! f.retries &&
                   (expiry ? bulk.accepted > 2 * kBulkRecord && bulk.accepted < 3 * kBulkRecord
                           : bulk.accepted == 4 * kBulkRecord),
               "slow TCP replay did not observe the selected inactivity and close deadlines");
    readExactThenEOF(f.peer, "P");
    progressTeardown(&f);
}

#ifndef TCP_PAUSE_TEST_LISTENER
static void runFailureAfterEst(void)
{
    twfSetCase("a failed replay after connecting Est aborts without retry");
    tcp_progress_fixture_t f;
    progressSetup(&f, false);
    beginFixtureConnect(f.io);
    sbuf_t *prefix = twfTrackAcquired(sbufCreate(kTcpWritePauseCharge));
    sbufAppendBytesInPlace(prefix, "AB", 2);
    submit(f.line, prefix);
    sendBytes(f.line, "C");
    awaitWrite(f.line, progressRetry);
    short_write_fd = f.fd;
    wioConnectCallBack(f.io);
    twfRequire(f.est_calls == 1 && ! f.retries && writeHeld(f.line) && wioGetWriteBufSize(f.io) == 1 &&
                   tunnelReceiverPayloadPending(adapter, f.line, true),
               "connector failed to establish with a short write and parked upload");
    observed_write_fd   = f.fd;
    observed_send_count = 0;
    fail_send_number    = 2;
    expectSocketFailure(f.io, EPIPE);
    discard wloopProcessEvents(f.env.loop, 0);
    observed_write_fd = -1;
    twfRequire(! lineIsAlive(f.line) && f.aborts == 1 && ! f.retries && ! f.finishes && f.est_calls == 1 &&
                   ! fail_send_number && ! adapter_close && progressSocketClosed(&f),
               "failed WW replay after Est was treated as successful");
    readExactThenEOF(f.peer, "AB");
    progressTeardown(&f);
}
#endif
