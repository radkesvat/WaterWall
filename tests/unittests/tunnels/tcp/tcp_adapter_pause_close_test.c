/*
 * Covers: tcp adapter pause close.
 * Cases: runCapacityCase, runWriteCompletionCase, runActiveWriteChargeCase, runQueuedWriteFailureCase,
 * runCloseDiscardBudgetCase, runCloseDiscardFlushCase, runCloseLingerUncappedCase, runLateInitCase,
 * runResolverPreEstCase, runAcceptedInitPauseCase, runDirectionalPair, runReadPreferenceCase,
 * runConnectorGreetingCase. Remaining scenario calls are explicit in main.
 * CTest: waterwall.tcpconnector_pause_close_unit; waterwall.tcplistener_pause_close_unit
 * Loopback: waterwall.tcpconnector_paused_eof; waterwall.tcplistener_paused_eof
 * Organization: One source is compiled separately for TcpListener and TcpConnector. The shared
 * socketpair/send oracle compares the two ownership roles with the same Pause, write-completion and
 * charge cases.
 */
#ifdef TCP_PAUSE_TEST_LISTENER
#include "TcpListener/structure.h"
#ifdef TCP_PAUSE_TEST_MUX
#include "MuxClient/interface.h"
#endif
#ifdef TCP_PAUSE_TEST_DIRECT
#include "TcpConnector/interface.h"
#include "TcpListener/interface.h"
#define kTunnelStateSize kTcpConnectorTunnelStateSize
#define kLineStateSize   kTcpConnectorLineStateSize
#include "TcpConnector/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize
#endif
enum
{
    kWriteUpstream = 0
};
typedef tcplistener_lstate_t adapter_lstate_t;
typedef tcplistener_tstate_t adapter_tstate_t;
#else
#include "TcpConnector/structure.h"
enum
{
    kWriteUpstream = 1
};
typedef tcpconnector_lstate_t adapter_lstate_t;
typedef tcpconnector_tstate_t adapter_tstate_t;
#endif

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/adapter_feedback.h"
#include "iowatcher.h"
#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "splice_buffer.h"
#include "wloop_internal.h"

#include <fcntl.h>
#include <linux/sockios.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static tunnel_t *adapter, *neighbor;

typedef enum idle_timer_action_e
{
    kIdleTimerNormal,
    kIdleTimerRefuse,
    kIdleTimerRequestStop,
} idle_timer_action_t;

static idle_timer_action_t idle_timer_action;
static bool              refuse_flush;
static bool              controlled_pair;
static unsigned          controlled_shutdowns;
static int               eof_fd = -1;

// One readable marker supplies the controlled zero-byte receive. This permits
// either completion order on a real poll. --loopback uses an actual peer FIN.
ssize_t __real_recv(int fd, void *buf, size_t length, int flags);
ssize_t __wrap_recv(int fd, void *buf, size_t length, int flags);
ssize_t __wrap_recv(int fd, void *buf, size_t length, int flags)
{
    const ssize_t count = __real_recv(fd, buf, length, flags);
    if (fd != eof_fd || count < 0)
        return count;
    twfRequire(count == 1 && ((char *) buf)[0] == '!' && flags == 0, "EOF marker overtook input");
    eof_fd = -1;
    return 0;
}

static unsigned long long test_clock_us;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return test_clock_us ? test_clock_us : __real_getHRTimeUs();
}

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat)
{
    if (refuse_flush && timeout == WIO_DEFAULT_CLOSE_TIMEOUT && repeat == 1)
    {
        refuse_flush = false;
        return NULL;
    }
    const idle_timer_action_t action = idle_timer_action;
    idle_timer_action                = kIdleTimerNormal;
    if (action == kIdleTimerRefuse)
        return NULL; // Inject timer refusal independently of shutdown.
    wtimer_t *timer = __real_wtimerAdd(loop, cb, timeout, repeat);
    if (action == kIdleTimerRequestStop)
        twfRequire(timer != NULL && wloopCurrentThreadInNormalCallback(loop) && wloopRequestQuiesce(loop),
                   "failed to request shutdown during accept");
    return timer;
}

static int      observed_write_fd = -1;
static int      observed_send_flags[4];
static unsigned observed_send_count;
static unsigned fail_send_number;
static int      short_write_fd = -1;
static int      blocked_write_fd = -1;
enum
{
    kResponseHalf = 512 * 1024,
    kFirstWrite   = 300 * 1024
};
static struct
{
    int      fd;
    size_t   accepted;
    unsigned sends, shutdowns;
} scripted = {.fd = -1};

enum
{
    kBulkRecord   = 1024 * 1024,
    kBulkProgress = 32 * 1024
};
static struct
{
    int    fd;
    size_t accepted;
} bulk = {.fd = -1};

int __real_shutdown(int fd, int how);
int __wrap_shutdown(int fd, int how);
int __wrap_shutdown(int fd, int how)
{
    if (fd == scripted.fd)
        twfRequire(how == SHUT_WR && scripted.accepted == 2 * kResponseHalf && scripted.shutdowns++ == 0,
                   "client FIN preceded the last response byte or repeated");
    if (controlled_pair)
    {
        twfRequire(how == SHUT_WR && ! controlled_shutdowns++, "unexpected repeated TCP half-close");
        return 0;
    }
    return __real_shutdown(fd, how);
}
ssize_t         __real_send(int fd, const void *buf, size_t len, int flags);
ssize_t         __wrap_send(int fd, const void *buf, size_t len, int flags);

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    if (fd == scripted.fd)
    {
        static const size_t writes[] = {kFirstWrite, kResponseHalf - kFirstWrite, 1, kResponseHalf - 1};
        const unsigned      n        = scripted.sends++;
        twfRequire(n < ARRAY_SIZE(writes) && ! (flags & MSG_MORE) &&
                       len == kResponseHalf - scripted.accepted % kResponseHalf && len >= writes[n],
                   "unexpected fallback write span or hint");
        for (size_t i = 0; i < writes[n]; ++i)
            twfRequire(((const uint8_t *) buf)[i] == (uint8_t) ((scripted.accepted + i) * 13 + n / 2),
                       "fallback response reordered or duplicated bytes");
        scripted.accepted += writes[n];
        return (ssize_t) writes[n];
    }
    if (fd == bulk.fd)
    {
        const size_t index = bulk.accepted / kBulkRecord;
        twfRequire(index < 4 && len == kBulkRecord - bulk.accepted % kBulkRecord,
                   "bulk response lost an ordered suffix");
        for (size_t i = 0; i < kBulkProgress; ++i)
            twfRequire(((const uint8_t *) buf)[i] == (unsigned) ('A' + index), "bulk output changed");
        bulk.accepted += kBulkProgress;
        return kBulkProgress;
    }
    if (fd == blocked_write_fd)
    {
        blocked_write_fd = -1;
        errno            = EAGAIN;
        return -1;
    }
    if (fd == short_write_fd)
    {
        twfRequire(len > 1, "short-write fixture needs more than one byte");
        short_write_fd = -1;
        return controlled_pair ? write(fd, buf, 1) : __real_send(fd, buf, 1, flags);
    }
    if (fd == observed_write_fd)
    {
        twfRequire(observed_send_count < ARRAY_SIZE(observed_send_flags), "unexpected extra adapter drain send");
        observed_send_flags[observed_send_count++] = flags;
        if (observed_send_count == fail_send_number)
        {
            fail_send_number = 0;
            errno            = EPIPE;
            return -1;
        }
    }
    return controlled_pair ? write(fd, buf, len) : __real_send(fd, buf, len, flags);
}

typedef struct tcp_progress_fixture_s
{
    twf_worker_env_t    env;
    tunnel_chain_t     *chain;
    local_idle_table_t *tables[1];
    line_t             *line;
    wio_t              *io;
    int                 fd;
    int                 peer;
    unsigned            retries, finishes, cleanups, aborts, adapter_finishes;
    unsigned            init_calls, est_calls;
    line_failure_t      opening_failure;
    bool                peer_shutdown_at_finish;
    size_t              greeting_bytes;
    tunnel_t           *resolver;
    node_t              resolver_node;
} tcp_progress_fixture_t;
static tcp_progress_fixture_t *progress_fixture;
static wio_t                  *fail_read_registration;
static bool                    inject_startup_failure;
static bool                    queue_at_neighbor;
static void                    expectSocketFailure(wio_t *io, int error);

static void progressCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    tcp_progress_fixture_t *fixture = progress_fixture;
    twfRequire(t == adapter && line == fixture->line && fixture->cleanups++ == 0, "adapter cleanup repeated");
    fixture->aborts += reason == kLineCleanupAbort;
    tcpAdapterCleanup(t, line, reason);
}

static void progressAdapterFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == adapter && progress_fixture->adapter_finishes++ == 0 &&
                   ! tunnelReceiverPayloadPending(t, line, kWriteUpstream),
               "adapter Finish repeated or overtook an earlier Payload");
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelDownstreamFinish(t, line);
#else
    tcpconnectorTunnelUpstreamFinish(t, line);
#endif
}

static void progressSetupWithSockets(tcp_progress_fixture_t *fixture, bool with_resolver, const int sockets[2]);
static void progressTeardown(tcp_progress_fixture_t *fixture);

// Closing the socket returns its handle to the pool. Observe the descriptor separately.
static bool progressSocketClosed(const tcp_progress_fixture_t *fixture)
{
    return ! wioExists(fixture->env.loop, fixture->fd) && fcntl(fixture->fd, F_GETFD) == -1 && errno == EBADF;
}

/* Bind first so the fixture uses the same slot order and line pools as the live path. */
static tunnel_chain_t *bindAdapter(tunnel_t *prefix)
{
    adapter->onLineCleanup = tcpAdapterCleanup;
    if (kWriteUpstream)
        adapter->onRetryDownstream = tcpAdapterRetryRead;
    else
        adapter->onRetryUpstream = tcpAdapterRetryRead;
#ifdef TCP_PAUSE_TEST_LISTENER
    twfRequire(prefix == NULL, "listener fixture has no prefix");
    adapter->fnPayloadD = tcplistenerTunnelDownstreamPayload;
    adapter->fnFinishD  = tcplistenerTunnelDownstreamFinish;
    tunnelBind(adapter, neighbor);
    return twfChainCreate((tunnel_t *[]) {adapter, neighbor}, 2, false);
#else
    adapter->fnPayloadU = tcpconnectorTunnelUpstreamPayload;
    adapter->fnFinishU  = tcpconnectorTunnelUpstreamFinish;
    if (prefix != NULL)
    {
        tunnelBind(neighbor, prefix);
        tunnelBind(prefix, adapter);
        return twfChainCreate((tunnel_t *[]) {neighbor, prefix, adapter}, 3, false);
    }
    tunnelBind(neighbor, adapter);
    return twfChainCreate((tunnel_t *[]) {neighbor, adapter}, 2, false);
#endif
}

/* The socket is already connected. Apply the deliberate write hold only
 * after the listener's accept or the connector's Init has installed it. */
static line_t *createQueuedLine(tcp_progress_fixture_t *fixture)
{
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "failed to create adapter socket pair");
    progressSetupWithSockets(fixture, false, sockets);
    line_t *line = fixture->line;
    twfRequire(fixture->init_calls == 1 && lineCanStartWork(line, adapter) && lineCanStartWork(line, neighbor),
               "queued adapter line did not initialize both participants");
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(ls->io == fixture->io && wioGetFD(ls->io) == sockets[0] && ls->idle_handle != NULL,
               "adapter did not register the queued socket");
    blocked_write_fd = sockets[0];
    return line;
}

static void submit(line_t *line, sbuf_t *buf)
{
#ifdef TCP_PAUSE_TEST_LISTENER
    tunnelPrevDownstreamPayload(neighbor, line, buf);
#else
    tunnelNextUpstreamPayload(neighbor, line, buf);
#endif
}

static void pauseAdapter(line_t *line)
{
    tunnelHoldPressure(neighbor, line, ! kWriteUpstream);
}

static void resumeAdapter(line_t *line)
{
    tunnelReleaseInput(neighbor, line, ! kWriteUpstream);
}

static bool writeHeld(line_t *line)
{
    return tunnelConsumerPaused(neighbor, line, kWriteUpstream);
}

static void awaitWrite(line_t *line, TunnelProgressFn retry)
{
    if (kWriteUpstream)
        neighbor->onRetryUpstream = retry;
    else
        neighbor->onRetryDownstream = retry;
    twfRequire(writeHeld(line) && tunnelWrite(neighbor, line, kWriteUpstream) == kTunnelFlowWaiting,
               "socket hold missed the waiting producer");
}

static void finishLine(line_t *line)
{
    tunnelCloseFrom(neighbor, line);
}

static sbuf_t *makeInput(buffer_pool_t *pool, bool splice_input)
{
    sbuf_t *buf;
    if (splice_input)
    {
#if WW_HAVE_SPLICE
        buf = bufferpoolGetSpliceBuffer(pool);
        twfRequire(buf != NULL, "failed to check out input private pipe");
        twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], "payload", 7) == 7, "failed to fill input private pipe");
        buf->capacity = (uint32_t) buf->initial_headroom + 7;
#else
        twfRequire(false, "splice fixture is unsupported");
        return NULL;
#endif
    }
    else
    {
        buf = bufferpoolGetLargeBuffer(pool);
        sbufWrite(buf, "payload", 7);
    }
    sbufSetLength(buf, 7);
    sbufShiftLeft(buf, 4);
    sbufWrite(buf, "HDR:", 4);
    return buf;
}

static void runPauseCase(bool splice_input, bool close_line)
{
    twfSetCase(close_line ? (splice_input ? "close during a write hold with splice input"
                                          : "close during a write hold with ordinary input")
                          : (splice_input ? "replay after a write hold with splice input"
                                          : "replay after a write hold with ordinary input"));
    tcp_progress_fixture_t fixture;
    line_t                *line = createQueuedLine(&fixture);
    wio_t                 *io   = fixture.io;
#if WW_HAVE_SPLICE
    twfRequire(wioEnableSplice(io) == 0, "failed to enable reads before queued preference check");
#ifdef TCP_PAUSE_TEST_LISTENER
    linePreferOrdinaryReadUpstream(line);
#else
    linePreferOrdinaryReadDownstream(line);
#endif
#endif
    sbuf_t        *input           = makeInput(fixture.env.pool, splice_input);
    const uint32_t recycled_before = twfRecycleCount();
    submit(line, input);
    twfRequire(writeHeld(line) && write_queue_size(&io->write_queue) == 1 && wioGetCallBackWrite(io) != NULL,
               "write hold lost the FIFO or write wake");
    if (close_line)
        finishLine(line);
    else
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufAppendBytesInPlace(buf, "nested", 6);
        submit(line, buf);
        twfRequire(writeHeld(line) && write_queue_size(&io->write_queue) == 1,
                   "in-flight payload escaped the adapter gate");
    }
    twfRequire(! wioIsSpliceEnabled(io), "queued payload did not apply read preference");
    if (close_line)
    {
        twfRequire(! lineIsAlive(line) && wioIsOpened(io) && wioIsDraining(io),
                   "Finish did not detach the pending socket drain");
        twfRequireLineStateZeroed(line, adapter, "paused write reused destroyed line state");
    }
    else
        twfRequire(lineIsAlive(line) && tunnelReceiverPayloadPending(adapter, line, kWriteUpstream) &&
                       lineQueuedCost(line, kWriteUpstream).bytes == 6,
                   "the nested write escaped the adapter gate");

    const size_t length = close_line ? 11 : 17;
    twfRequire(write_queue_size(&io->write_queue) == 1 && wioGetWriteBufSize(io) == 11 &&
                   write_queue_front(&io->write_queue)->buf == input,
               "Pause lost the original buffer or its queued suffix");
    for (unsigned i = 0; i < 32 && (close_line ? ! progressSocketClosed(&fixture) : writeHeld(line)); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    char wire[17];
    if (! close_line)
        twfRequire(wioCheckWriteComplete(io) && wioGetWriteCharge(io) == 0, "queued output retained a charge");
    twfRequire(recv(fixture.peer, wire, length, MSG_DONTWAIT) == (ssize_t) length &&
                   memoryEqual(wire, "HDR:payloadnested", length),
               "queued write changed its FIFO bytes");
    twfRequireEqualU32(
        twfRecycleCount(), recycled_before + (close_line ? 1U : 2U), "queued buffers were not settled once");
    if (! close_line)
        twfRequire(! writeHeld(line), "the drained socket retained the producer hold");
    if (splice_input)
    {
        sbuf_t *reused = bufferpoolGetSpliceBuffer(fixture.env.pool);
        twfRequire(reused == input && sbufSpliceIsReusable(reused), "private body was not settled");
        bufferpoolReuseBuffer(fixture.env.pool, reused);
    }
    if (! close_line)
        finishLine(line);
    twfRequire(progressSocketClosed(&fixture), "adapter close left the socket open");
    twfRequireLineStateZeroed(line, adapter, "normal cleanup left adapter state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "closed line retained unexpected references");
    progressTeardown(&fixture);
}

static void runCapacityCase(void)
{
    twfSetCase("TCP gate bounds later allocations in WW and aborts overflow");
    tcp_progress_fixture_t fixture;
    line_t                *line   = createQueuedLine(&fixture);
    sbuf_t                *active = twfTrackAcquired(sbufCreate(1));
    sbufAppendBytesInPlace(active, "A", 1);
    const size_t active_charge = sbufGetQueueCharge(active);
    submit(line, active);
    twfRequire(writeHeld(line), "direct stall did not hold the producer");
    size_t   accepted_charge = 0;
    unsigned entries         = 0;
    while (lineIsAlive(line))
    {
        sbuf_t *buf = twfTrackAcquired(sbufCreate(1024 * 1024));
        sbufAppendBytesInPlace(buf, "B", 1);
        const size_t charge = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
        const bool   fits   = accepted_charge + charge <= kLinePayloadLimit;
        submit(line, buf);
        ++entries;
        if (fits)
        {
            accepted_charge += charge;
            const buffer_budget_cost_t used = lineQueuedCost(line, kWriteUpstream);
            twfRequire(lineIsAlive(line) && used.bytes == entries && used.charge == accepted_charge &&
                           wioGetWriteCharge(fixture.io) == active_charge && wioGetWriteBufSize(fixture.io) == 1,
                       "a blocked suffix bypassed WW accounting or entered WIO");
        }
        else
            twfRequire(! lineIsAlive(line), "WW queue overflow did not settle the line");
        twfRequire(entries <= 8, "tiny-write queue is not bounded");
    }
    twfRequire(fixture.aborts == 1 && ! fixture.finishes && ! fixture.retries && progressSocketClosed(&fixture),
               "overflow failed to discard the attached socket and queued suffix");
    progressTeardown(&fixture);
}

static void onDrainRetry(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && progress_fixture->retries++ == 0 &&
                   tunnelWrite(t, line, kWriteUpstream) == kTunnelFlowProceed,
               "drain retried the wrong producer");
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(wioCheckWriteComplete(ls->io) && wioGetCallBackWrite(ls->io) == NULL && wioGetWriteCharge(ls->io) == 0,
               "retry preceded drain/accounting settlement");
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 1);
    sbufWrite(buf, "C", 1);
    submit(line, buf);
    finishLine(line);
}

static void runWriteCompletionCase(bool finish_queued)
{
    twfSetCase(finish_queued ? "TCP Finish flushes queued writes with bounded MORE hints"
                             : "TCP write completion preserves FIFO across retry and Finish");
    tcp_progress_fixture_t fixture;
    line_t                *line = createQueuedLine(&fixture);
    wio_t                 *io   = fixture.io;

    for (unsigned i = 0; i < 2; ++i)
    {
        // Trigger a write hold by crossing the independent retained-capacity watermark.
        sbuf_t *buf =
            i == 0 ? twfTrackAcquired(sbufCreate(kTcpWritePauseCharge)) : bufferpoolGetLargeBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        sbufWrite(buf, i == 0 ? "A" : "B", 1);
        submit(line, buf);
    }
    sbuf_t *empty = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(empty, 0);
    submit(line, empty);
    observed_write_fd   = wioGetFD(io);
    observed_send_count = 0;
    awaitWrite(line, onDrainRetry);
    if (finish_queued)
        finishLine(line);
    for (unsigned i = 0; i < 32 && ! progressSocketClosed(&fixture); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    observed_write_fd = -1;
    twfRequire(fixture.retries == ! finish_queued && observed_send_count == (finish_queued ? 2U : 3U),
               "adapter did not send each queued buffer");
    for (unsigned i = 0; i < observed_send_count; ++i)
    {
        twfRequire((observed_send_flags[i] & MSG_MORE) == 0, "adapter MORE hint counted an entry still held by WW");
        twfRequire((observed_send_flags[i] & MSG_NOSIGNAL) != 0, "adapter send lost SIGPIPE suppression");
    }
    twfRequire(! lineIsAlive(line) && progressSocketClosed(&fixture), "queued Finish left the line or socket alive");
    char         wire[3];
    const size_t bytes = finish_queued ? 2 : 3;
    twfRequire(recv(fixture.peer, wire, bytes, MSG_WAITALL) == (ssize_t) bytes && memoryEqual(wire, "ABC", bytes),
               "write completion changed FIFO bytes");
    twfRequireLineStateZeroed(line, adapter, "nested drain close left state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "closed line retained unexpected references");
    progressTeardown(&fixture);
}

static void progressInit(tunnel_t *t, line_t *line)
{
    tcp_progress_fixture_t *fixture = progress_fixture;
#ifdef TCP_PAUSE_TEST_LISTENER
    twfRequire(t == neighbor, "listener Init used the wrong participant");
    fixture->line = line;
    lineRef(line);
#else
    twfRequire(t == adapter && line == fixture->line, "connector Init used the wrong association");
    // A resolver prefix simulates an outstanding connect. Otherwise the
    // socketpair is established before WIO adoption.
    fixture->io->connected  = fixture->resolver == NULL;
    fixture->io->connecting = fixture->resolver != NULL;
    fixture->tables[0]      = localIdleTableCreate(fixture->env.loop);
    twfRequire(tcpAdapterAttach(t, line, fixture->io, fixture->tables[0], true, 60000, kReadWriteTimeoutMs),
               "failed to attach the connector's WIO and idle item");
#endif
    ++fixture->init_calls;
}
static void progressFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "write failure finished the wrong neighbor");
    ++progress_fixture->finishes;
    progress_fixture->peer_shutdown_at_finish = lineHasPeerWriteShutdown(line);
    twfRequireLineStateZeroed(line, adapter, "terminal callback preceded adapter cleanup");
    // An inline Finish can see the descriptor. A queued Finish can run after release.
    if (wioExists(progress_fixture->env.loop, progress_fixture->fd))
        twfRequire(weventGetUserdata(progress_fixture->env.loop->ios.ptr[progress_fixture->fd]) == NULL,
                   "socket loss left WIO pointing at retired state");
    twfRequire(lineIsAlive(line) && ! lineTunnelIsAttached(line, adapter),
               "write failure notified its peer before adapter retirement");
}
#ifndef TCP_PAUSE_TEST_LISTENER
static void connectorEst(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && line == progress_fixture->line, "connector Est used the wrong association");
    ++progress_fixture->est_calls;
}
#endif

static void progressRetry(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && lineIsAlive(line), "write progress resumed a dead/wrong line");
    twfRequire(tunnelWrite(t, line, kWriteUpstream) == kTunnelFlowProceed, "producer woke before its write was ready");
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(wioCheckWriteComplete(ls->io) && wioGetCallBackWrite(ls->io) == NULL && wioGetWriteCharge(ls->io) == 0,
               "write progress resumed before all retained allocation charges were released");
    ++progress_fixture->retries;
}

static void progressSetupTunnels(tcp_progress_fixture_t *fixture, bool with_resolver)
{
    memoryZero(fixture, sizeof(*fixture));
    progress_fixture = fixture;
    controlled_shutdowns = 0;
    twfWorkerEnvSetup(&fixture->env, 4096, 64);
    adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor = tunnelCreate(NULL, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to construct write-progress tunnels");
    adapter_tstate_t *ts = tunnelGetState(adapter);
    ts->idle_tables      = fixture->tables;
#ifndef TCP_PAUSE_TEST_LISTENER
    if (with_resolver)
    {
        fixture->resolver_node = nodeDomainResolverGet();
        fixture->resolver      = fixture->resolver_node.createHandle(&fixture->resolver_node);
        twfRequire(fixture->resolver != NULL, "failed to construct real resolver prefix");
    }
#else
    discard with_resolver;
    ts->initial_idle_timeout_ms = ts->active_idle_timeout_ms = 60000;
#endif
}

#ifdef TCP_PAUSE_TEST_LISTENER
static void acceptSocket(void *event)
{
    tcplistenerOnInboundConnected(event);
}
#endif

static void progressBindSockets(tcp_progress_fixture_t *fixture, tunnel_t *prefix, const int sockets[2])
{
    fixture->chain         = bindAdapter(prefix);
    adapter->onLineCleanup = progressCleanup;
#ifdef TCP_PAUSE_TEST_LISTENER
    adapter->fnFinishD = progressAdapterFinish;
#else
    adapter->fnFinishU = progressAdapterFinish;
#endif
    fixture->peer  = sockets[1];
    fixture->fd    = sockets[0];
    fixture->io    = wioGet(fixture->env.loop, sockets[0]);
    twfRequire(fixture->io != NULL, "progress WIO adoption failed");
#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnInitU                                        = progressInit;
    neighbor->fnFinishU                                      = progressFinish;
    struct sockaddr_in peer                                  = {
                                         .sin_family = AF_INET, .sin_port = htons(1234), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    wioSetPeerAddr(fixture->io, (struct sockaddr *) &peer, sizeof(peer));
    wioDetach(fixture->io);
    socket_accept_result_t *accepted = memoryAllocateZero(sizeof(*accepted));
    accepted->io                     = fixture->io;
    accepted->tunnel                 = adapter;
    accepted->wid                    = 0;
    accepted->real_localport         = 1234;
    wevent_t event                   = {.loop = fixture->env.loop};
    weventSetUserData(&event, accepted);
    if (inject_startup_failure)
        fail_read_registration = fixture->io;
    wloopInvokeNormalCallback(event.loop, acceptSocket, &event);
    if (inject_startup_failure)
        return;
    twfRequire(fixture->line != NULL && lineCanStartWork(fixture->line, adapter),
               "listener did not admit fixture line");
    // The test drives only writes; peer closure must be observed by the write path.
    wioReadStop(fixture->io);
#else
    adapter->fnInitU    = progressInit;
    neighbor->fnEstD    = connectorEst;
    neighbor->fnFinishD = progressFinish;
    fixture->line       = twfObservedLine(neighbor);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    if (fixture->resolver == NULL)
        tunnelNextUpstreamInit(neighbor, fixture->line);
#endif
}

static void progressSetupWithSockets(tcp_progress_fixture_t *fixture, bool with_resolver, const int sockets[2])
{
    progressSetupTunnels(fixture, with_resolver);
    progressBindSockets(fixture, fixture->resolver, sockets);
}

static void progressSetup(tcp_progress_fixture_t *fixture, bool with_resolver)
{
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0, "progress socketpair failed");
    if (! controlled_pair)
    {
        const int send_size = 4096;
        twfRequire(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_size, sizeof(send_size)) == 0,
                   "failed to limit fixture socket send buffer");
    }
    progressSetupWithSockets(fixture, with_resolver, sockets);
}
static void progressTeardown(tcp_progress_fixture_t *fixture)
{
    if (lineCanStartWork(fixture->line, adapter))
        finishLine(fixture->line);
    twfRequire(! lineIsAlive(fixture->line), "write-progress line did not settle on close");
    if (fixture->resolver != NULL)
        twfRequireLineStateZeroed(fixture->line, fixture->resolver, "resolver state survived source Finish");
    twfRequireLineStateZeroed(fixture->line, adapter, "write-progress state survived close");
    twfRequire(twfLineRefCount(fixture->line) == 1, "write-progress line reference leaked");
    twfReleaseObservedLine(fixture->line);
    twfRequireNoLeakedBuffers();
    if (fixture->tables[0] != NULL)
        localidletableDestroy(fixture->tables[0]);
    if (fixture->peer >= 0)
        close(fixture->peer);
    twfChainDestroy(fixture->chain);
    tunnelDestroy(adapter);
    if (fixture->resolver != NULL)
    {
        fixture->resolver->onDestroy(fixture->resolver, wwLifecycleStartupRollback());
        memoryFree(fixture->resolver_node.type);
    }
    tunnelDestroy(neighbor);
    twfWorkerEnvTeardown(&fixture->env);
    progress_fixture = NULL;
}
static size_t progressReadPeer(tcp_progress_fixture_t *fixture, size_t offset, size_t body_bytes)
{
    char chunk[16384];
    for (;;)
    {
        ssize_t n = recv(fixture->peer, chunk, sizeof(chunk), MSG_DONTWAIT);
        if (n <= 0)
        {
            twfRequire(n == 0 || errno == EAGAIN || errno == EWOULDBLOCK, "unexpected progress peer read failure");
            return offset;
        }
        for (ssize_t i = 0; i < n; ++i, ++offset)
        {
            char expected = offset < body_bytes ? 'A' : offset == body_bytes ? 'B' : 'C';
            twfRequire(offset < body_bytes + 2 && chunk[i] == expected, "partial-write drain changed FIFO bytes");
        }
    }
}

static input_result_t unexpectedLingerPayload(tunnel_t *t, line_t *line, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    discard t;
    discard line;
    discard buf;
    twfRequire(false, "detached adapter forwarded discarded input");
    return kInputReady;
}

static void configureCloseFixture(tcp_progress_fixture_t *fixture, bool linger_enabled)
{
    adapter_tstate_t *state       = tunnelGetState(adapter);
    state->linger_on_normal_close = linger_enabled;
#ifdef TCP_PAUSE_TEST_LISTENER
    discard fixture;
    neighbor->fnPayloadU = unexpectedLingerPayload;
#else
    // The fixture adopts a socket that completed its system connect before WIO saw it.
    wioConnectCallBack(fixture->io);
    neighbor->fnPayloadD = unexpectedLingerPayload;
#endif
}

static void makeCloseLoopbackSockets(int sockets[2])
{
    int listening  = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int connecting = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    twfRequire(listening >= 0 && connecting >= 0, "failed to create IPv4 loopback sockets");
    // Set the receiving peer's window before the handshake, including on the listening socket in connector tests.
#ifdef TCP_PAUSE_TEST_LISTENER
    const int receive_fd = connecting;
#else
    const int receive_fd = listening;
#endif
    const int receive_size = 4096;
    twfRequire(setsockopt(receive_fd, SOL_SOCKET, SO_RCVBUF, &receive_size, sizeof(receive_size)) == 0,
               "failed to bound peer TCP receive window");
    struct sockaddr_in addr     = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t          addr_len = sizeof(addr);
    twfRequire(bind(listening, (struct sockaddr *) &addr, addr_len) == 0 && listen(listening, 1) == 0 &&
                   getsockname(listening, (struct sockaddr *) &addr, &addr_len) == 0 &&
                   connect(connecting, (struct sockaddr *) &addr, addr_len) == 0,
               "failed to connect IPv4 loopback peer");
    const int accepted = accept4(listening, NULL, NULL, SOCK_CLOEXEC);
    twfRequire(accepted >= 0, "failed to accept IPv4 loopback peer");
    close(listening);
#ifdef TCP_PAUSE_TEST_LISTENER
    sockets[0] = accepted;
    sockets[1] = connecting;
#else
    sockets[0] = connecting;
    sockets[1] = accepted;
#endif
    const int send_size = 256 * 1024;
    twfRequire(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_size, sizeof(send_size)) == 0,
               "failed to provision kernel TCP send buffer");
}

static uint8_t closeLoopbackByte(size_t offset)
{
    return (uint8_t) (offset * 31 + offset / 251);
}

static void runPausedLoopbackClose(bool linger_enabled, bool unread_input, bool peer_write_shutdown)
{
    twfSetCase(peer_write_shutdown ? "detected fallback shutdown preserves IPv4 TCP body and EOF with linger disabled"
               : linger_enabled    ? "normal linger preserves IPv4 TCP body and EOF with reads paused and peer input"
               : unread_input      ? "disabled linger closes paused IPv4 TCP with unread peer input"
                                   : "disabled linger flushes paused IPv4 TCP with no peer input");
    int sockets[2];
    makeCloseLoopbackSockets(sockets);
    tcp_progress_fixture_t fixture;
    progressSetupWithSockets(&fixture, false, sockets);
    // Prepare the wake before Finish so the first dispatch cannot reuse the observed fd.
    twfRequire(wloopPrepareWakeup(fixture.env.loop), "failed to prepare loopback close fixture wakeup");
    configureCloseFixture(&fixture, linger_enabled);
    if (peer_write_shutdown)
    {
        lineMarkFallback(fixture.line);
        lineMarkPeerWriteShutdown(fixture.line);
    }
    pauseAdapter(fixture.line);
    twfRequire(tcpAdapterStartRead(lineGetState(fixture.line, adapter)) &&
                   tunnelRetryPending(adapter, fixture.line, ! kWriteUpstream),
               "failed to park fixture socket reads");
    twfRequire(! (fixture.io->events & WW_READ), "adapter did not stop reads on Pause");

    if (unread_input)
    {
        twfRequire(send(fixture.peer, "!", 1, 0) == 1, "failed to send the peer's unread byte");
        int queued_input = 0;
        twfRequire(ioctl(sockets[0], SIOCINQ, &queued_input) == 0 && queued_input == 1,
                   "peer byte did not remain unread before Finish");
    }
    const size_t body_size = 131072;
    sbuf_t      *body      = twfTrackAcquired(sbufCreate((uint32_t) body_size));
    for (size_t i = 0; i < body_size; ++i)
        sbufGetMutablePtr(body)[i] = closeLoopbackByte(i);
    sbufSetLength(body, (uint32_t) body_size);
    if (linger_enabled)
        short_write_fd = sockets[0];
    submit(fixture.line, body);
    if (linger_enabled)
    {
        twfRequire(short_write_fd == -1 && ! wioCheckWriteComplete(fixture.io),
                   "normal linger fixture requires response bytes queued in WIO");
    }
    else
    {
        int queued_output = 0;
        twfRequire(wioCheckWriteComplete(fixture.io) && ioctl(sockets[0], SIOCOUTQ, &queued_output) == 0 &&
                       queued_output > 0,
                   "regression requires outstanding kernel bytes and an empty WIO write queue");
    }
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && twfLineRefCount(fixture.line) == 1,
               "TCP Finish did not retire the line independently of the socket");
    twfRequireLineStateZeroed(fixture.line, adapter, "TCP Finish retained paused line state");

    const bool expect_linger = linger_enabled || peer_write_shutdown;
    if (! expect_linger)
    {
        twfRequire(progressSocketClosed(&fixture) && localidletableGetItemCount(fixture.tables[0]) == 0 &&
                       fixture.finishes == 0 && fixture.retries == 0,
                   "ordinary TCP Finish retained a paused socket or notified its retired line");
        if (unread_input)
        {
            // Linux may reset this connection during ordinary close.
            progressTeardown(&fixture);
            return;
        }
    }
    else
    {
        twfRequire(wioExists(fixture.env.loop, fixture.fd) && localidletableGetItemCount(fixture.tables[0]) == 1,
                   "TCP Finish did not retain the socket for bounded cleanup");
        twfRequire(weventGetUserdata(fixture.io) != lineGetState(fixture.line, adapter),
                   "late WIO callbacks could still enter the retired adapter");
    }

    size_t         received    = 0;
    bool           eof         = false;
    const uint64_t deadline_ms = wloopNowMonotonicMS(fixture.env.loop) + 10000;
    while (! eof && wloopNowMonotonicMS(fixture.env.loop) < deadline_ms)
    {
        discard       wloopProcessEvents(fixture.env.loop, 0);
        uint8_t       chunk[16384];
        const ssize_t count = recv(fixture.peer, chunk, sizeof(chunk), MSG_DONTWAIT);
        if (count < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                wwSleepMS(1);
                continue;
            }
            fprintf(stderr, "peer read failed at byte %zu with errno %d\n", received, errno);
            twfRequire(false, "peer received a socket error before clean EOF");
        }
        for (ssize_t i = 0; i < count; ++i, ++received)
            twfRequire(received < body_size && chunk[i] == closeLoopbackByte(received), "TCP body bytes changed");
        eof = count == 0;
    }
    twfRequire(eof, "peer never received TCP EOF");
    twfRequireEqualU32(received, body_size, "TCP Finish truncated accepted body bytes");

    if (expect_linger)
    {
        twfRequire(wioExists(fixture.env.loop, fixture.fd), "adapter released the socket before peer EOF");
        const uint32_t recycled = twfRecycleCount();
        twfRequire(send(fixture.peer, "late", 4, MSG_NOSIGNAL) == 4, "peer could not send after receiving EOF");
        for (unsigned attempt = 0; attempt < 200 && twfRecycleCount() == recycled; ++attempt)
            discard wloopProcessEvents(fixture.env.loop, 1);
        twfRequire(twfRecycleCount() > recycled, "detached adapter did not discard late input after EOF");
        twfRequire(shutdown(fixture.peer, SHUT_WR) == 0, "failed to close peer write side after EOF");
        for (unsigned attempt = 0; attempt < 200 && ! progressSocketClosed(&fixture); ++attempt)
            discard wloopProcessEvents(fixture.env.loop, 1);
    }
    twfRequire(progressSocketClosed(&fixture) && localidletableGetItemCount(fixture.tables[0]) == 0 &&
                   fixture.finishes == 0 && fixture.retries == 0,
               "TCP EOF drain retained socket state or called the retired line");
    progressTeardown(&fixture);
}

static void queueReadEOF(tcp_progress_fixture_t *fixture);

static void runCloseLingerCase(bool queued_output, bool stopping)
{
    twfSetCase(stopping        ? "detached socket drain is included in worker shutdown"
               : queued_output ? "linger Finish drains response before half-close and discards input"
                               : "linger Finish destroys line before socket linger");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);

    const size_t body_bytes = queued_output ? 256 * 1024 : 0;
    if (queued_output)
    {
        // This fixture isolates a detached flush. Split WW/WIO output has
        // its own ordered close case below.
        sbuf_t *body = twfTrackAcquired(sbufCreate(body_bytes + 2));
        memorySet(sbufGetMutablePtr(body), 'A', body_bytes);
        sbufSetLength(body, body_bytes);
        sbufAppendBytesInPlace(body, "BC", 2);
        if (controlled_pair)
            short_write_fd = fixture.fd;
        submit(fixture.line, body);
        twfRequire(! wioCheckWriteComplete(fixture.io), "linger fixture did not retain response bytes");
    }

    const hash_t   socket_id = (hash_t) wioGetID(fixture.io);
    finishLine(fixture.line);
    const uint64_t finish_ms = wloopNowMonotonicMS(fixture.env.loop);
    twfRequire(! lineIsAlive(fixture.line) && wioExists(fixture.env.loop, fixture.fd),
               "linger Finish did not separate line death from socket lifetime");
    twfRequireLineStateZeroed(fixture.line, adapter, "linger Finish retained adapter line state");
    twfRequire(twfLineRefCount(fixture.line) == 1, "socket linger retained a line reference");
    twfRequire(localidletableGetItemCount(fixture.tables[0]) == 1,
               "detached adapter disappeared from shutdown inventory");
    const local_idle_item_t *idle = localidletableGetIdleItemByHash(fixture.tables[0], socket_id);
    twfRequire(idle != NULL && idle->expire_at_ms == finish_ms + (queued_output ? 60000 : 5000),
               "detached adapter did not set the write flush or read idle deadline");

    if (stopping)
    {
        const int fd = wioGetFD(fixture.io);
        wloopRequestQuiesce(fixture.env.loop);
        wloopBeginQuiesce(fixture.env.loop);
#ifdef TCP_PAUSE_TEST_LISTENER
        tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleProcessShutdown());
        tcplistenerTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
        tcplistenerTunnelOnWorkerStop(adapter, 0, wwLifecycleProcessShutdown());
#else
        tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
        tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleProcessShutdown());
#endif
        twfRequire(fixture.tables[0] == NULL && fcntl(fd, F_GETFD) == -1 && errno == EBADF,
                   "worker stop retained detached socket or idle table");
    }
    else
    {
        size_t received = 0;
        for (unsigned i = 0; i < 1024 && ! wioCheckWriteComplete(fixture.io); ++i)
        {
            received = progressReadPeer(&fixture, received, body_bytes);
            discard wloopProcessEvents(fixture.env.loop, 0);
        }
        if (queued_output)
        {
            received = progressReadPeer(&fixture, received, body_bytes);
            twfRequire(received == body_bytes + 2, "adapter half-close truncated queued response");
        }
        char byte;
        twfRequire(controlled_pair ? controlled_shutdowns == 1 : recv(fixture.peer, &byte, 1, MSG_DONTWAIT) == 0,
                   "adapter did not send FIN after completing response output");
        const uint32_t recycled = twfRecycleCount();
        twfRequire(write(fixture.peer, "ignored", 7) == 7, "half-closed adapter stopped accepting input");
        for (unsigned i = 0; i < 32 && twfRecycleCount() == recycled; ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(twfRecycleCount() > recycled && wioExists(fixture.env.loop, fixture.fd),
                   "half-closed adapter did not discard input while remaining open");
        queueReadEOF(&fixture);
        for (unsigned i = 0; i < 32 && ! progressSocketClosed(&fixture); ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(progressSocketClosed(&fixture) && localidletableGetItemCount(fixture.tables[0]) == 0,
                   "peer EOF retained detached socket context");
    }
    twfRequire(fixture.finishes == 0 && fixture.retries == 0, "detached socket called a tunnel after Finish");
    progressTeardown(&fixture);
}

enum
{
    kCloseDiscardTestBytes = 1024 * 1024
};

static void deliverDiscardBytes(tcp_progress_fixture_t *fixture, uint32_t bytes)
{
    const wread_cb read_cb = wioGetCallBackRead(fixture->io);
    twfRequire(read_cb != NULL, "detached socket lost its discard callback");
    sbuf_t *buf = twfTrackAcquired(sbufCreate(bytes));
    sbufSetLength(buf, bytes);
    read_cb(fixture->io, buf);
}

static void requireDiscardCleanupClosed(tcp_progress_fixture_t *fixture, int fd)
{
    twfRequire(fcntl(fd, F_GETFD) == -1 && errno == EBADF, "discard cleanup retained its socket descriptor");
    twfRequire(fixture->tables[0] == NULL || localidletableGetItemCount(fixture->tables[0]) == 0,
               "discard cleanup retained its shutdown inventory entry");
    twfRequire(! lineIsAlive(fixture->line) && twfLineRefCount(fixture->line) == 1,
               "discard cleanup retained the normal line");
    twfRequireLineStateZeroed(fixture->line, adapter, "discard cleanup reused retired line state");
    twfRequire(fixture->finishes == 0 && fixture->retries == 0, "discard cleanup called a tunnel after Finish");
}

static void runCloseLingerUncappedCase(bool fallback, bool peer_write_shutdown)
{
    twfSetCase(fallback              ? "fallback peer shutdown keeps uncapped receive cleanup"
               : peer_write_shutdown ? "propagated peer write shutdown keeps uncapped receive cleanup"
                                     : "listener or zero-budget connector retains time-bounded receive cleanup");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, ! peer_write_shutdown);
#ifndef TCP_PAUSE_TEST_LISTENER
    adapter_tstate_t *state         = tunnelGetState(adapter);
    state->linger_max_discard_bytes = peer_write_shutdown ? kCloseDiscardTestBytes : 0;
#endif
    if (fallback)
        lineMarkFallback(fixture.line);
    if (peer_write_shutdown)
        lineMarkPeerWriteShutdown(fixture.line);
    twfRequire(lineIsFallback(fixture.line) == fallback, "propagating peer write shutdown changed fallback mode");
    const int fd = wioGetFD(fixture.io);
    finishLine(fixture.line);
    deliverDiscardBytes(&fixture, kCloseDiscardTestBytes + 1);
    twfRequire(fcntl(fd, F_GETFD) != -1 && (fixture.io->events & WW_READ) &&
                   localidletableGetItemCount(fixture.tables[0]) == 1,
               "uncapped listener, connector or fallback stopped at the ordinary byte budget");
    queueReadEOF(&fixture);
    for (unsigned attempt = 0; attempt < 32 && fcntl(fd, F_GETFD) != -1; ++attempt)
        discard wloopProcessEvents(fixture.env.loop, 0);
    requireDiscardCleanupClosed(&fixture, fd);
    progressTeardown(&fixture);
}

#ifndef TCP_PAUSE_TEST_LISTENER
static void runCloseDiscardBudgetCase(bool cross_limit)
{
    twfSetCase(cross_limit ? "connector closes when a receive crosses the cumulative discard budget"
                           : "connector closes exactly at the cumulative discard budget");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);
    adapter_tstate_t *state         = tunnelGetState(adapter);
    state->linger_max_discard_bytes = kCloseDiscardTestBytes;
    const int fd                    = wioGetFD(fixture.io);
    finishLine(fixture.line);
    deliverDiscardBytes(&fixture, kCloseDiscardTestBytes / 2);
    twfRequire(fcntl(fd, F_GETFD) != -1, "connector closed before half of its discard budget");
    deliverDiscardBytes(&fixture, kCloseDiscardTestBytes / 2 - 1);
    twfRequire(fcntl(fd, F_GETFD) != -1 && (fixture.io->events & WW_READ) &&
                   localidletableGetItemCount(fixture.tables[0]) == 1,
               "connector stopped receiving below its cumulative discard budget");
    deliverDiscardBytes(&fixture, cross_limit ? 2 : 1);
    requireDiscardCleanupClosed(&fixture, fd);
    progressTeardown(&fixture);
}

typedef enum discard_flush_finish_e
{
    kDiscardFlushComplete,
    kDiscardFlushTimeout,
    kDiscardFlushStop,
    kDiscardAcrossWriteShutdown
} discard_flush_finish_t;

static void runCloseDiscardFlushCase(discard_flush_finish_t completion)
{
    const bool across_shutdown = completion == kDiscardAcrossWriteShutdown;
    twfSetCase(across_shutdown ? "connector preserves discarded-byte accounting across write shutdown"
               : completion == kDiscardFlushTimeout ? "exhausted discard budget retains the original flush expiry"
               : completion == kDiscardFlushStop
                   ? "worker stop releases a budget-exhausted pending flush"
                   : "exhausted discard budget stops reads and preserves accepted output");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);
    adapter_tstate_t *state         = tunnelGetState(adapter);
    state->linger_max_discard_bytes = kCloseDiscardTestBytes;
    const size_t body_bytes         = 256 * 1024;
    // Keep a single final remainder. Additional records would still
    // belong to WW and would prevent the transfer this fixture exercises.
    sbuf_t *body = twfTrackAcquired(sbufCreate(body_bytes + 2));
    memorySet(sbufGetMutablePtr(body), 'A', body_bytes);
    sbufSetLength(body, body_bytes);
    sbufAppendBytesInPlace(body, "BC", 2);
    if (controlled_pair)
        short_write_fd = fixture.fd;
    submit(fixture.line, body);
    twfRequire(! wioCheckWriteComplete(fixture.io), "discard-budget fixture requires queued output");

    const uint64_t start_ms      = __real_getHRTimeUs() / 1000;
    test_clock_us                = start_ms * 1000;
    const int    fd              = wioGetFD(fixture.io);
    const hash_t socket_id       = (hash_t) wioGetID(fixture.io);
    finishLine(fixture.line);
    test_clock_us              = 0;
    const size_t pending_bytes = wioGetWriteBufSize(fixture.io);
    twfRequire(pending_bytes != 0, "Finish did not retain the accepted output");
    fixture.env.loop->cur_hrtime = (start_ms + 10000) * 1000;
    deliverDiscardBytes(&fixture, kCloseDiscardTestBytes - (across_shutdown ? 1 : 0));
    twfRequire(fcntl(fd, F_GETFD) != -1, "discard exhaustion abandoned queued output");
    twfRequire(wioGetWriteBufSize(fixture.io) == pending_bytes &&
                   ((fixture.io->events & WW_READ) != 0) == across_shutdown,
               "discard exhaustion lost accepted output or retained read interest");
    const local_idle_item_t *idle = localidletableGetIdleItemByHash(fixture.tables[0], socket_id);
    twfRequire(idle != NULL && idle->expire_at_ms == start_ms + 60000,
               "discard input replaced or extended the original flush deadline");
    twfRequire(! lineIsAlive(fixture.line) && twfLineRefCount(fixture.line) == 1,
               "pending discard cleanup retained a live line or extra reference");

    if (completion == kDiscardFlushTimeout)
    {
        localidletableTestSetNowMS(fixture.tables[0], start_ms + 60000 - 1);
        localidletableTestRunExpiry(fixture.tables[0]);
        twfRequire(fcntl(fd, F_GETFD) != -1, "budget-exhausted flush expired before its original deadline");
        localidletableTestSetNowMS(fixture.tables[0], start_ms + 60000);
        localidletableTestRunExpiry(fixture.tables[0]);
    }
    else if (completion == kDiscardFlushStop)
    {
        wloopRequestQuiesce(fixture.env.loop);
        wloopBeginQuiesce(fixture.env.loop);
        tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
        tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleProcessShutdown());
        twfRequire(fixture.tables[0] == NULL, "worker stop retained the budget-exhausted drain table");
    }
    else
    {
        wloopUpdateTime(fixture.env.loop);
        size_t received = 0;
        for (unsigned attempt = 0; attempt < 1024; ++attempt)
        {
            if (across_shutdown ? wioCheckWriteComplete(fixture.io) : fcntl(fd, F_GETFD) == -1)
                break;
            received = progressReadPeer(&fixture, received, body_bytes);
            discard wloopProcessEvents(fixture.env.loop, 0);
        }
        received = progressReadPeer(&fixture, received, body_bytes);
        twfRequire(received == body_bytes + 2, "discard budget truncated accepted output or changed FIFO");
        char byte;
        twfRequire(controlled_pair && across_shutdown ? controlled_shutdowns == 1
                                                      : recv(fixture.peer, &byte, 1, MSG_DONTWAIT) == 0,
                   "discard-budget output completion did not close the sending direction");
        if (across_shutdown)
        {
            twfRequire(fcntl(fd, F_GETFD) != -1 && wioCheckWriteComplete(fixture.io),
                       "under-budget flush did not enter receive cleanup");
            deliverDiscardBytes(&fixture, 1);
        }
    }
    requireDiscardCleanupClosed(&fixture, fd);
    wloopUpdateTime(fixture.env.loop);
    progressTeardown(&fixture);
}
#endif

typedef enum linger_expiry_e
{
    kLingerIdleExpiry,
    kLingerAbsoluteTimerExpiry,
    kLingerAbsoluteReadExpiry
} linger_expiry_t;

static void readAtLingerDeadline(wevent_t *event)
{
    tcp_progress_fixture_t *fixture = weventGetUserdata(event);
    wio_t                  *io      = fixture->io;
    local_idle_item_t      *item    = localidletableGetIdleItemByHash(fixture->tables[0], (hash_t) wioGetID(io));
    twfRequire(item != NULL && item->userdata != NULL, "detached socket lost its deadline");
    fixture->env.loop->cur_hrtime = item->expire_at_ms * 1000;
    sbuf_t *buf                   = bufferpoolGetSmallBuffer(fixture->env.pool);
    sbufSetLength(buf, 1);
    wioHandleRead(io, buf);
    twfRequire(progressSocketClosed(fixture) && localidletableGetItemCount(fixture->tables[0]) == 0,
               "detached linger did not release its socket and idle item inside the read batch");
}

static void runCloseLingerDeadlineCase(linger_expiry_t expiry)
{
    const bool idle_expiry = expiry == kLingerIdleExpiry;
    twfSetCase(idle_expiry ? "normal linger releases an idle socket at five seconds"
               : expiry == kLingerAbsoluteReadExpiry
                   ? "input at the absolute linger deadline closes the socket"
                   : "linger input refresh cannot extend the absolute socket deadline");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);
#ifndef TCP_PAUSE_TEST_LISTENER
    adapter_tstate_t *state         = tunnelGetState(adapter);
    state->linger_max_discard_bytes = kCloseDiscardTestBytes;
#endif
    const uint64_t start_ms = __real_getHRTimeUs() / 1000;
    test_clock_us           = start_ms * 1000;
    finishLine(fixture.line);
    test_clock_us = 0;
    twfRequire(! lineIsAlive(fixture.line), "linger deadline fixture retained its normal line");

    const int      fd        = wioGetFD(fixture.io);
    const hash_t   key       = (hash_t) wioGetID(fixture.io);
    const uint64_t offsets[] = {4000, 8000, 12000, 16000, 20000, 24000, 28000, 29999};
    for (size_t i = 0; ! idle_expiry && i < ARRAY_SIZE(offsets); ++i)
    {
        fixture.env.loop->cur_hrtime = (start_ms + offsets[i]) * 1000 + 999;
        deliverDiscardBytes(&fixture, 1);
        local_idle_item_t *idle = localidletableGetIdleItemByHash(fixture.tables[0], key);
        twfRequire(wioExists(fixture.env.loop, fixture.fd) && idle != NULL &&
                       idle->expire_at_ms == start_ms + min(offsets[i] + 5000, UINT64_C(30000)),
                   "input did not refresh inactivity within the fixed 30-second cap");
    }
    const uint64_t deadline = start_ms + (idle_expiry ? 5000 : 30000);
    if (expiry == kLingerAbsoluteReadExpiry)
    {
        wevent_t event = {.cb = readAtLingerDeadline, .userdata = &fixture};
        twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
                   "failed to dispatch the final linger read");
    }
    else
    {
        localidletableTestSetNowMS(fixture.tables[0], deadline - 1);
        localidletableTestRunExpiry(fixture.tables[0]);
        twfRequire(fcntl(fd, F_GETFD) != -1, "detached socket expired before its deadline");
        localidletableTestSetNowMS(fixture.tables[0], deadline);
        localidletableTestRunExpiry(fixture.tables[0]);
    }
    twfRequire(fcntl(fd, F_GETFD) == -1 && errno == EBADF && localidletableGetItemCount(fixture.tables[0]) == 0,
               "detached socket retained its descriptor or inventory at the deadline");
    twfRequire(fixture.finishes == 0 && fixture.retries == 0, "socket deadline called a tunnel after Finish");
    wloopUpdateTime(fixture.env.loop);
    progressTeardown(&fixture);
}

static void runCloseLingerAdmissionCase(void)
{
    twfSetCase("quiescence refuses a new detached socket drain");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);
    wloopRequestQuiesce(fixture.env.loop);
    wloopBeginQuiesce(fixture.env.loop);
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleProcessShutdown());
    tcplistenerTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
#else
    tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
#endif
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && progressSocketClosed(&fixture) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "late Finish retained a line, socket or new idle entry during quiescence");
    twfRequire(fixture.aborts == 1 && ! fixture.adapter_finishes && ! fixture.finishes && ! fixture.retries,
               "quiescence allowed ordinary Finish instead of forcing cleanup");
    progressTeardown(&fixture);
}

static void runCloseLingerUnhealthyCase(bool read_eof)
{
    twfSetCase(read_eof ? "Finish at peer EOF refuses a new detached socket drain"
                        : "Finish on a socket with an error refuses a new detached socket drain");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);
    if (read_eof)
        fixture.io->read_eof = 1;
    else
        fixture.io->error = ECONNRESET;
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && progressSocketClosed(&fixture) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "Finish retained an unhealthy socket or idle entry");
    twfRequire(fixture.finishes == 0 && fixture.retries == 0,
               "Finish on an unhealthy socket reflected a callback toward its sender");
    progressTeardown(&fixture);
}

#ifndef TCP_PAUSE_TEST_LISTENER
static void beginFixtureConnect(wio_t *io)
{
    io->connected  = 0;
    io->connecting = 1;
    wioSetCallBackConnect(io, tcpconnectorOnOutBoundConnected);
}

typedef enum pending_connect_e
{
    kPendingUnused,
    kPendingWrite,
    kPendingPartial,
    kPendingDialError,
    kPendingFirstWriteError,
    kPendingTimeout,
    kPendingAmbiguousError
} pending_connect_t;

static void armPendingDialTimeout(tcp_progress_fixture_t *fixture)
{
    fixture->io->connect_timeout = 1;
    fixture->io->connect_timer   = wtimerAddDeadline(fixture->env.loop, wioConnectTimeout, 1);
    twfRequire(fixture->io->connect_timer != NULL, "failed to arm a pending dial timeout");
    fixture->io->connect_timer->privdata = fixture->io;
}

static void completePendingConnect(wevent_t *event)
{
    wio_t *io = wioResolveDeferredEvent(event);
    if (io != NULL)
        wioConnectCallBack(io);
}

static void runCloseLingerPendingConnectCase(pending_connect_t mode)
{
    twfSetCase("Finish cancels an unused dial and retains accepted output through connect");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_tstate_t *state       = tunnelGetState(adapter);
    state->linger_on_normal_close = true;
    beginFixtureConnect(fixture.io);
    twfRequire(! wioIsConnected(fixture.io), "fixture socket unexpectedly published WIO connect completion");
    const adapter_lstate_t *ls      = lineGetState(fixture.line, adapter);
    const uint64_t          initial = ls->idle_handle->expire_at_ms;

    if (mode != kPendingUnused)
    {
        sbuf_t *buf = twfTrackAcquired(sbufCreate(3));
        sbufAppendBytesInPlace(buf, "ABC", 3);
        submit(fixture.line, buf);
        twfRequire(wioGetWriteBufSize(fixture.io) == 3 && wioGetWriteCharge(fixture.io) != 0 &&
                       ! writeHeld(fixture.line) && ls->idle_handle->expire_at_ms == initial,
                   "connecting write failed retention or counted enqueue as activity");
    }
    // A native connect may already have succeeded while its notification was waiting.
    wevent_t completion = wioMakeDeferredEvent(fixture.io, completePendingConnect);
    completion.loop     = fixture.env.loop;
    if (mode == kPendingTimeout)
        armPendingDialTimeout(&fixture);
    else
        twfRequire(wloopPostEvent(fixture.env.loop, &completion), "could not queue connect completion");
    finishLine(fixture.line);
    if (mode == kPendingUnused)
        twfRequire(! lineIsAlive(fixture.line) && progressSocketClosed(&fixture) &&
                       wioResolveDeferredEvent(&completion) == NULL,
                   "Finish retained an unused dial");
    else
        twfRequire(tunnelFinishIsDeferred(adapter, fixture.line) && lineHasCloseDeadline(fixture.line) &&
                       ! lineCanStartWork(fixture.line, adapter) && ! wioIsDraining(fixture.io) &&
                       localidletableGetItemCount(fixture.tables[0]) == 1 && ! (wioGetEvents(fixture.io) & WW_READ),
                   "Finish released the pending dial before output could start");
    if (mode == kPendingPartial)
        short_write_fd = fixture.fd;
    if (mode == kPendingFirstWriteError)
    {
        observed_write_fd   = fixture.fd;
        observed_send_count = 0;
        fail_send_number    = 1;
    }
    if (mode == kPendingDialError)
        wioFailConnect(fixture.io, ECONNREFUSED);
    if (mode == kPendingAmbiguousError)
        wioCloseWithError(fixture.io, ECONNREFUSED);
    discard wloopProcessEvents(fixture.env.loop, 2);
    if (mode == kPendingPartial)
        twfRequire(tunnelFinishIsDeferred(adapter, fixture.line) && wioGetWriteBufSize(fixture.io) == 2 &&
                       ! (wioGetEvents(fixture.io) & WW_READ) && ls->idle_handle->expire_at_ms > initial,
                   "partial connect completion detached, armed a read or missed write activity");
    for (unsigned i = 0; i < 32 && lineIsAlive(fixture.line); ++i)
        discard wloopProcessEvents(fixture.env.loop, 2);
    observed_write_fd  = -1;
    const bool success = mode == kPendingWrite || mode == kPendingPartial;
    char       wire[4];
    twfRequire(! lineIsAlive(fixture.line) && fixture.cleanups == 1 && fixture.adapter_finishes == 1 &&
                   fixture.aborts == (mode >= kPendingDialError) && ! fixture.finishes && ! fixture.retries &&
                   ! fixture.est_calls && progressSocketClosed(&fixture) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0 &&
                   recv(fixture.peer, wire, sizeof(wire), MSG_DONTWAIT) == (success ? 3 : 0) &&
                   (! success || (memoryEqual(wire, "ABC", 3) && recv(fixture.peer, wire, 1, MSG_DONTWAIT) == 0)),
               "pending connect lost output, escaped the sealed edge or failed cleanup");
    if (mode == kPendingTimeout || mode == kPendingDialError)
        twfRequire(fixture.line->failure.cause ==
                           (mode == kPendingTimeout ? kLineFailureConnectTimeout : kLineFailureConnect) &&
                       fixture.line->failure.error == (mode == kPendingTimeout ? ETIMEDOUT : ECONNREFUSED),
                   "failed dial lost its diagnosis during the required Finish drain");
    if (mode == kPendingAmbiguousError)
        twfRequire(fixture.line->failure.cause == kLineFailureTransport && fixture.line->failure.error == ECONNREFUSED,
                   "unattributed refusal was treated as a proved dial failure");
    progressTeardown(&fixture);
}

static void answerInit(tunnel_t *t, line_t *line)
{
    tunnelSetOpenFailureRole(t, line, kOpenFailureAnswer);
    tunnelNextUpstreamInit(t, line);
}

static void answerFinish(tunnel_t *t, line_t *line)
{
    twfRequire(! progress_fixture->opening_failure && ! lineTunnelIsAttached(line, adapter),
               "opening result repeated or overtook adapter cleanup");
    progress_fixture->opening_failure = tunnelOpenFailure(t, line);
}

static void runOpenFailureCase(pending_connect_t mode)
{
    twfSetCase("only a proved dial failure can reject a queued upload toward an answering protocol");
    tcp_progress_fixture_t fixture;
    progressSetupTunnels(&fixture, false);
    tunnel_t *answer = tunnelCreate(NULL, 0, 0);
    int       sockets[2];
    twfRequire(answer && socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0,
               "opening failure fixture setup failed");
    answer->fnInitU   = answerInit;
    answer->fnFinishD = answerFinish;
    progressBindSockets(&fixture, answer, sockets);
    beginFixtureConnect(fixture.io);
    sbuf_t *buf = twfTrackAcquired(sbufCreate(3));
    sbufAppendBytesInPlace(buf, "ABC", 3);
    submit(fixture.line, buf);
    twfRequire(wioGetWriteBufSize(fixture.io) == 3, "pending dial did not retain the upload");

    line_failure_t expected = kLineFailureNone;
    int            error    = ETIMEDOUT;
    if (mode == kPendingTimeout)
    {
        expected = kLineFailureConnectTimeout;
        armPendingDialTimeout(&fixture);
        for (unsigned i = 0; i < 32 && lineIsAlive(fixture.line); ++i)
            discard wloopProcessEvents(fixture.env.loop, 2);
    }
    else if (mode == kPendingDialError)
    {
        expected = kLineFailureConnect;
        error    = ECONNREFUSED;
        wioFailConnect(fixture.io, error);
    }
    else if (mode == kPendingFirstWriteError)
    {
        error               = EPIPE;
        observed_write_fd   = fixture.fd;
        observed_send_count = 0;
        fail_send_number    = 1;
        wioConnectCallBack(fixture.io);
        observed_write_fd = -1;
        twfRequire(! fail_send_number, "first queued send never ran");
    }
    else
        wioCloseWithError(fixture.io, error); // Same error as a dial timeout, with no evidence of the phase.

    const bool answered = expected != kLineFailureNone;
    char       wire;
    twfRequire(! lineIsAlive(fixture.line) && fixture.cleanups == 1 && fixture.aborts == ! answered &&
                   fixture.finishes == answered && fixture.opening_failure == expected && ! fixture.est_calls &&
                   ! fixture.retries && progressSocketClosed(&fixture) &&
                   ! localidletableGetItemCount(fixture.tables[0]) && recv(fixture.peer, &wire, 1, MSG_DONTWAIT) == 0,
               "opening classification changed delivery or left the adapter attached");
    twfRequire(fixture.line->failure.cause == (answered ? expected : kLineFailureTransport) &&
                   fixture.line->failure.error == error,
               "socket diagnosis lost its phase or native error");
    progressTeardown(&fixture);
    tunnelDestroy(answer);
}
#endif

static void runOrdinaryCloseCase(bool fallback)
{
    twfSetCase(fallback ? "retiring a fallback peer shutdown restores ordinary close with linger enabled"
                        : "disabled normal linger closes the descriptor immediately");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, fallback);
    if (fallback)
    {
        lineMarkFallback(fixture.line);
        twfRequire(! lineHasPeerWriteShutdown(fixture.line),
                   "entering fallback marked a peer write shutdown before detection");
        lineMarkPeerWriteShutdown(fixture.line);
        lineMarkPeerWriteShutdown(fixture.line);
        twfRequire(lineHasPeerWriteShutdown(fixture.line), "missing fallback peer write shutdown");
        lineClearPeerWriteShutdown(fixture.line);
        twfRequire(lineIsFallback(fixture.line) && ! lineHasPeerWriteShutdown(fixture.line),
                   "clearing peer write shutdown must leave fallback mode intact");
    }
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && progressSocketClosed(&fixture) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "ordinary close retained a socket or idle entry");
    progressTeardown(&fixture);
}

static void runActiveWriteChargeCase(bool overflow)
{
    twfSetCase(overflow ? "a WW overflow aborts an active partial write"
                        : "partial progress retains WIO charge and leaves the suffix charged in WW");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    const size_t body_bytes = 256 * 1024;
    sbuf_t      *active     = twfTrackAcquired(sbufCreate(MAX_WRITE_BUFSIZE / 2));
    sbufSetLength(active, body_bytes);
    memorySet(sbufGetMutablePtr(active), 'A', body_bytes);
    const size_t active_charge = sbufGetQueueCharge(active);
    if (controlled_pair)
        short_write_fd = fixture.fd;
    submit(fixture.line, active);
    const size_t pending_bytes = wioGetWriteBufSize(fixture.io);
    twfRequire(pending_bytes > 0 && pending_bytes < body_bytes && wioGetWriteCharge(fixture.io) == active_charge &&
                   write_queue_size(&fixture.io->write_queue) == 1 && writeHeld(fixture.line),
               "real socket write did not retain the partial active allocation");
    awaitWrite(fixture.line, progressRetry);
    sbuf_t *suffix = twfTrackAcquired(sbufCreate(1U << 20));
    sbufAppendBytesInPlace(suffix, "BC", 2);
    const size_t queued = sbufGetQueueCharge(suffix) + tunnelQueuedEventSize();
    submit(fixture.line, suffix);
    twfRequire(wioGetWriteCharge(fixture.io) == active_charge && wioGetWriteBufSize(fixture.io) == pending_bytes &&
                   lineQueuedCost(fixture.line, kWriteUpstream).charge == queued,
               "combined write charge diverged");
    size_t received = progressReadPeer(&fixture, 0, body_bytes);
    if (controlled_pair)
        short_write_fd = fixture.fd;
    discard wloopProcessEvents(fixture.env.loop, 0);
    const size_t remaining = wioGetWriteBufSize(fixture.io);
    twfRequire(remaining > 0 && remaining < pending_bytes && wioGetWriteCharge(fixture.io) == active_charge &&
                   lineQueuedCost(fixture.line, kWriteUpstream).charge == queued &&
                   remaining == sbufGetLength(write_queue_front(&fixture.io->write_queue)->buf),
               "partial progress changed the charge or the parked suffix");
    if (overflow)
    {
        submit(fixture.line, twfTrackAcquired(sbufCreate(kLinePayloadLimit)));
        twfRequire(! lineIsAlive(fixture.line) && fixture.aborts == 1 && ! fixture.finishes &&
                       progressSocketClosed(&fixture),
                   "overflow did not abort both queues");
    }
    else
    {
        for (unsigned i = 0; i < 1024 && ! fixture.retries; ++i)
        {
            received = progressReadPeer(&fixture, received, body_bytes);
            discard wloopProcessEvents(fixture.env.loop, 0);
        }
        twfRequire(wioCheckWriteComplete(fixture.io) && wioGetWriteCharge(fixture.io) == 0,
                   "completed write retained a reservation");
    }
    received = progressReadPeer(&fixture, received, body_bytes);
    twfRequire(received == (overflow ? body_bytes - remaining : body_bytes + 2) && fixture.retries == ! overflow,
               "active partial-write drain changed output or retry count");
    progressTeardown(&fixture);
}

// Inspect the error and budget while the close callback still owns its descriptor.
static wclose_cb adapter_close;
static int       expected_socket_error;

static void observeSocketFailure(wio_t *io)
{
    twfRequire(wioIsClosed(io) && wioGetFD(io) >= 0 && wioGetCallBackClose(io) == NULL && wioGetWriteCharge(io) == 0 &&
                   (expected_socket_error == 0 || wioGetError(io) == expected_socket_error),
               "terminal callback lost the descriptor, error or write settlement");
    wclose_cb close_cb = adapter_close;
    adapter_close      = NULL;
    close_cb(io);
    twfRequire(weventGetUserdata(io) == NULL, "socket loss left WIO pointing at retired state");
}

static void expectSocketFailure(wio_t *io, int error)
{
    twfRequire(adapter_close == NULL && wioGetCallBackClose(io) != NULL, "missing or unfinished close callback");
    adapter_close         = wioGetCallBackClose(io);
    expected_socket_error = error;
    wioSetCallBackClose(io, observeSocketFailure);
}

static void runSmallPartialWriteCase(bool fail_retry)
{
    twfSetCase(fail_retry ? "backend failure on the queued remainder retires the TCP adapter without retry"
                          : "small direct partial TCP write pauses below the queued admission threshold");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls  = lineGetState(fixture.line, adapter);
    sbuf_t           *buf = twfTrackAcquired(sbufCreate(2));
    sbufWrite(buf, "AB", 2);
    sbufSetLength(buf, 2);
    const size_t charge = sbufGetQueueCharge(buf);
    twfRequire(charge < kTcpWritePauseBytes, "small write exceeds the queued Pause threshold");
    short_write_fd = wioGetFD(fixture.io);
    submit(fixture.line, buf);
    twfRequire(short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 && writeHeld(fixture.line) &&
                   wioGetCallBackWrite(ls->io) != NULL && wioGetWriteCharge(ls->io) == charge,
               "small direct partial write did not publish retained ownership and Pause");
    awaitWrite(fixture.line, progressRetry);
    if (fail_retry)
    {
        // Only the backend sees this error. The original Payload already returned.
        observed_write_fd   = wioGetFD(fixture.io);
        observed_send_count = 0;
        fail_send_number    = 1;
        expectSocketFailure(fixture.io, EPIPE);
    }
    for (unsigned i = 0;
         i < 32 && (fail_retry ? ! progressSocketClosed(&fixture) : ! wioCheckWriteComplete(fixture.io));
         ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    char wire[2];
    if (fail_retry)
    {
        observed_write_fd = -1;
        twfRequire(observed_send_count == 1 && fail_send_number == 0 && adapter_close == NULL &&
                       progressSocketClosed(&fixture) && ! lineIsAlive(fixture.line) && fixture.aborts == 1 &&
                       ! fixture.finishes && fixture.retries == 0 &&
                       recv(fixture.peer, wire, sizeof(wire), MSG_DONTWAIT) == 1 && wire[0] == 'A',
                   "failed backend write retried the suffix, resumed the producer or missed Finish");
    }
    else
        twfRequire(wioCheckWriteComplete(fixture.io) && fixture.retries == 1 && ! writeHeld(fixture.line) &&
                       recv(fixture.peer, wire, sizeof(wire), MSG_DONTWAIT) == sizeof(wire) &&
                       memoryEqual(wire, "AB", sizeof(wire)),
                   "small partial write did not drain in order with one retry");
    progressTeardown(&fixture);
}

static input_result_t replyBeforeCompletion(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == neighbor && line == progress_fixture->line, "queued reply used the wrong line");
    submit(line, buf);
    return kInputReady;
}

static void queueReply(tcp_progress_fixture_t *fixture)
{
    sbuf_t *buf = twfTrackAcquired(sbufCreate(2));
    sbufWrite(buf, "BC", 2);
    sbufSetLength(buf, 2);
#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnPayloadU = replyBeforeCompletion;
    tunnelNextUpstreamPayload(adapter, fixture->line, buf);
#else
    neighbor->fnPayloadD = replyBeforeCompletion;
    tunnelPrevDownstreamPayload(adapter, fixture->line, buf);
#endif
    twfRequire(tunnelReceiverPayloadPending(queue_at_neighbor ? neighbor : adapter,
                                            fixture->line,
                                            queue_at_neighbor ? ! kWriteUpstream : kWriteUpstream),
               "reply did not wait at the expected input");
}

static void completeBeforeReply(wio_t *io)
{
    tcp_progress_fixture_t *fixture = progress_fixture;
    twfRequire(io == fixture->io && wioCheckWriteComplete(io), "expected completion of the prefix");
    if (queue_at_neighbor)
        tunnelHoldInput(neighbor, fixture->line, ! kWriteUpstream);
    queueReply(fixture);
    if (queue_at_neighbor)
    {
        tunnelReleaseInput(neighbor, fixture->line, ! kWriteUpstream);
        twfRequire(! tunnelReceiverPayloadPending(adapter, fixture->line, kWriteUpstream),
                   "a queued reaction reached the TCP input too soon");
    }
    else
        twfRequire(! lineRunnableEventCount(fixture->line) && linePayloadParked(fixture->line, kWriteUpstream),
                   "the reversed reply did not park at the TCP gate");
    wioSetCallBackWrite(io, tcpAdapterOnWriteComplete);
    wloopInvokeWriteCallback(io);
    twfRequire(lineRunnableEventCount(fixture->line) == 1 &&
                   tunnelInputReleasing(adapter, fixture->line, kWriteUpstream) == ! queue_at_neighbor,
               "write completion waited for the wrong backlog");
    short_write_fd = wioGetFD(io);
}

static void runCompletionBeforeReply(bool pending_reaction)
{
    queue_at_neighbor = pending_reaction;
    twfSetCase("TCP completion waits for a queued reply before releasing Pause");
    tcp_progress_fixture_t fixture;
    line_t                *line   = createQueuedLine(&fixture);
    sbuf_t                *prefix = twfTrackAcquired(sbufCreate(kTcpWritePauseCharge));
    sbufWrite(prefix, "A", 1);
    sbufSetLength(prefix, 1);
    submit(line, prefix);
    awaitWrite(line, progressRetry);
    wioSetCallBackWrite(fixture.io, completeBeforeReply);
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0, "failed to dispatch completion");
    twfRequire(short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 && writeHeld(line) && fixture.retries == 0,
               "partial reply broke an outstanding Pause");
    for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(fixture.retries == 1 && ! writeHeld(fixture.line) && progressReadPeer(&fixture, 0, 1) == 3,
               "write pressure did not settle once after the complete reply");
    queue_at_neighbor = false;
    progressTeardown(&fixture);
}

static void requireFailedSocket(tcp_progress_fixture_t *fixture)
{
    twfRequire(adapter_close == NULL && progressSocketClosed(fixture) && fixture->line->aborting &&
                   localidletableGetItemCount(fixture->tables[0]) == 0 && ! lineCanStartWork(fixture->line, adapter),
               "terminal adapter retained admission, socket or idle item");
}

#ifndef TCP_PAUSE_TEST_LISTENER
static void failedDrain(wevent_t *event)
{
    tcp_progress_fixture_t *fixture = weventGetUserdata(event);
    wioConnectCallBack(fixture->io);
    requireFailedSocket(fixture);
    twfRequire(observed_send_count == 1 && fail_send_number == 0 && ! fixture->finishes && ! fixture->retries &&
                   ! fixture->est_calls,
               "failed first connecting write emitted Est, Finish or retry");
}
#endif

static void runQueuedWriteFailureCase(bool connecting)
{
    twfSetCase(connecting ? "failed connecting write suppresses Est and retry"
                          : "second FIFO write fails with an active reservation and a queued suffix");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
#ifndef TCP_PAUSE_TEST_LISTENER
    if (connecting)
        beginFixtureConnect(fixture.io);
    else
#endif
        blocked_write_fd = wioGetFD(fixture.io);
    for (unsigned i = 0; i < 3; ++i)
    {
        sbuf_t *buf =
            i == 0 ? twfTrackAcquired(sbufCreate(kTcpWritePauseCharge)) : bufferpoolGetLargeBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        sbufWrite(buf, "ABC" + i, 1);
        submit(fixture.line, buf);
    }
    observed_write_fd   = wioGetFD(fixture.io);
    observed_send_count = 0;
    awaitWrite(fixture.line, progressRetry);
    fail_send_number    = connecting ? 1 : 2;
    expectSocketFailure(fixture.io, EPIPE);
#ifndef TCP_PAUSE_TEST_LISTENER
    if (connecting)
    {
        wevent_t event = {.cb = failedDrain, .userdata = &fixture};
        twfRequire(wloopPostEvent(fixture.env.loop, &event), "failed to post connecting failure");
    }
#endif
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0 && progressSocketClosed(&fixture) && adapter_close == NULL,
               "failed write left the WIO or its reservations live");
    twfRequire(observed_send_count == (connecting ? 1U : 2U) && ! lineIsAlive(fixture.line) && fixture.aborts == 1 &&
                   ! fixture.finishes && ! fixture.retries && ! fixture.est_calls &&
                   progressReadPeer(&fixture, 0, 1) == ! connecting,
               "failed write did not abort once with only the sent prefix on the wire");
    observed_write_fd = -1;
    progressTeardown(&fixture);
}

static void failDirectWrite(wevent_t *event)
{
    tcp_progress_fixture_t *fixture = weventGetUserdata(event);
    sbuf_t *first = twfTrackAcquired(sbufCreate(1));
    sbufWrite(first, "A", 1);
    sbufSetLength(first, 1);
    submit(fixture->line, first);
    requireFailedSocket(fixture);
    twfRequire(observed_send_count == 1 && ! lineRunnableEventCount(fixture->line) && ! fixture->finishes,
               "failed direct write scheduled ordinary Finish");
}

static void submitAfterFailure(wevent_t *event)
{
    tcp_progress_fixture_t *fixture  = weventGetUserdata(event);
    const uint32_t          recycled = twfRecycleCount();
    sbuf_t *second = twfTrackAcquired(sbufCreate(1));
    sbufWrite(second, "B", 1);
    sbufSetLength(second, 1);
    submit(fixture->line, second);
    twfRequire(fixture->line->aborting && observed_send_count == 1 && twfRecycleCount() == recycled + 1 &&
                   ! writeHeld(fixture->line) && fixture->retries == 0 && fixture->finishes == 0,
               "input following a failed direct write retried I/O or escaped the batch");
    if (event->privdata != NULL)
    {
        finishLine(fixture->line);
        twfRequire(fixture->line->aborting && progressSocketClosed(fixture),
                   "competing close reopened work after descriptor release");
    }
}

static void runDirectWriteFailureReentryCase(bool finish_first)
{
    twfSetCase(finish_first ? "peer closes during pending Abort"
                            : "retired TCP adapter drops later input in the same wake");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    close(fixture.peer);
    fixture.peer        = -1;
    observed_write_fd   = wioGetFD(fixture.io);
    observed_send_count = 0;
    if (controlled_pair)
        fail_send_number = 1;
    expectSocketFailure(fixture.io, EPIPE);
    wevent_t first      = {.cb = failDirectWrite, .userdata = &fixture};
    wevent_t second     = {.cb = submitAfterFailure, .userdata = &fixture, .privdata = finish_first ? &fixture : NULL};
    twfRequire(wloopPostEvent(fixture.env.loop, &first) && wloopPostEvent(fixture.env.loop, &second) &&
                   wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "failed to drive the TCP terminal wake");
    twfRequire(! lineIsAlive(fixture.line) && progressSocketClosed(&fixture) && ! fixture.finishes &&
                   fixture.aborts == 1 && fixture.retries == 0 && observed_send_count == 1 &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "failed direct write did not close once without retry");
    observed_write_fd = -1;
    progressTeardown(&fixture);
}

static void runTerminalSocketLoss(bool queued_reply)
{
    twfSetCase(queued_reply ? "socket loss cancels an earlier queued reply"
                            : "socket loss on an idle line aborts without an ordinary Finish");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    wloopEnterOperation();
    if (queued_reply)
        queueReply(&fixture);
    const uint32_t recycled = twfRecycleCount();
    expectSocketFailure(fixture.io, ECONNRESET);
    wioCloseWithError(fixture.io, ECONNRESET);
    requireFailedSocket(&fixture);
    twfRequire(! fixture.finishes && ! fixture.retries,
               "socket loss turned into an orderly close or released the producer");
    wloopLeaveOperation(fixture.env.loop);
    twfRequire(progressSocketClosed(&fixture) && ! lineIsAlive(fixture.line) && fixture.aborts == 1 &&
                   ! fixture.finishes && fixture.retries == 0 && twfRecycleCount() == recycled + queued_reply,
               "socket loss did not settle the earlier reply and Finish once");
    progressTeardown(&fixture);
}

static unsigned idle_expiry_warnings;

static void countIdleExpiry(int level, const char *message, int length)
{
    discard message;
    if (level == LOG_LEVEL_WARN && length > 0)
        ++idle_expiry_warnings;
}

static void runIdleEnd(bool stop)
{
    twfSetCase(stop ? "worker drain closes an idle TCP socket without reporting expiry"
                    : "natural TCP idle expiry warns once and aborts");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "failed to create idle log fixture");
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, countIdleExpiry);
    idle_expiry_warnings = 0;
    if (stop)
    {
#ifdef TCP_PAUSE_TEST_LISTENER
        tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleProcessShutdown());
#endif
        wloopBeginQuiesce(fixture.env.loop);
        tunnelDispatchQuiesce(&fixture.env.worker);
#ifdef TCP_PAUSE_TEST_LISTENER
        tcplistenerTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
#else
        tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
#endif
        wloopQuiesceNormalWork(fixture.env.loop);
        tunnelDispatchDrain(&fixture.env.worker);
        twfRequire(lineIsAlive(fixture.line) && localidletableGetItemCount(fixture.tables[0]) == 1,
                   "idle socket did not reach the adapter's own inventory drain");
#ifdef TCP_PAUSE_TEST_LISTENER
        tcplistenerTunnelOnWorkerStop(adapter, 0, wwLifecycleProcessShutdown());
#else
        tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleProcessShutdown());
#endif
        twfRequire(fixture.tables[0] == NULL, "worker stop retained the TCP idle table");
    }
    else
    {
        const adapter_lstate_t *ls = lineGetState(fixture.line, adapter);
        localidletableTestSetNowMS(fixture.tables[0], ls->idle_handle->expire_at_ms);
        localidletableTestRunExpiry(fixture.tables[0]);
        twfRequire(! localidletableGetItemCount(fixture.tables[0]), "expiry retained the idle socket");
    }
    twfRequire(idle_expiry_warnings == (unsigned) ! stop, "TCP idle warning did not distinguish expiry from drain");
    twfRequire(fixture.line->failure.cause == (stop ? kLineFailureShutdown : kLineFailureIdleTimeout),
               "TCP idle diagnosis did not distinguish expiry from drain");
    twfRequire(! lineIsAlive(fixture.line) && progressSocketClosed(&fixture) && fixture.aborts == 1 &&
                   ! fixture.finishes && ! fixture.retries,
               "idle end retained a line, sent Finish or left the socket attached");
    networkloggerDestroy();
    progressTeardown(&fixture);
}

static void runQuiescedWrite(void)
{
    twfSetCase("refused final output leaves a live socket for owner cleanup");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    wloopBeginQuiesce(fixture.env.loop);
    sbuf_t *buf = twfTrackAcquired(sbufCreate(1));
    sbufSetLength(buf, 1);
    submit(fixture.line, buf);
    tunnelDispatchQuiesce(&fixture.env.worker);
    tunnelDispatchDrain(&fixture.env.worker);
    if (lineIsAlive(fixture.line))
        tunnelFailLine(adapter, fixture.line);
    twfRequire(progressSocketClosed(&fixture) && ! lineIsAlive(fixture.line) && fixture.aborts == 1 &&
                   ! fixture.finishes && ! fixture.retries,
               "quiescence left required output or a live socket");
    progressTeardown(&fixture);
}

int           __real_wioAdd(wio_t *io, wio_cb cb, int events);
int           __wrap_wioAdd(wio_t *io, wio_cb cb, int events);
int           __wrap_wioAdd(wio_t *io, wio_cb cb, int events)
{
    if (io == fail_read_registration && events == WW_READ)
    {
        fail_read_registration = NULL;
        if (inject_startup_failure)
            expectSocketFailure(io, 0);
        return -1;
    }
    return __real_wioAdd(io, cb, events);
}

static void runInitialReadFailure(void)
{
    twfSetCase("failed first read registration aborts startup exactly once");
    tcp_progress_fixture_t fixture;
    inject_startup_failure = true;
    progressSetup(&fixture, false);
#ifndef TCP_PAUSE_TEST_LISTENER
    fail_read_registration = fixture.io;
    wioSetCallBackConnect(fixture.io, tcpconnectorOnOutBoundConnected);
    wioConnectCallBack(fixture.io);
#endif
    inject_startup_failure = false;
    twfRequire(fail_read_registration == NULL && ! lineIsAlive(fixture.line) && fixture.aborts == 1 &&
                   ! fixture.finishes && ! fixture.est_calls && ! fixture.retries && adapter_close == NULL &&
                   progressSocketClosed(&fixture),
               "startup survived read failure or emitted a flow event");
    progressTeardown(&fixture);
}

static void runReadRegistrationFailure(bool watch_eof)
{
    twfSetCase(watch_eof ? "failed EOF watch retires the listener during Pause"
                         : "failed read registration on retry retires the adapter before returning");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    if (! watch_eof)
        pauseAdapter(fixture.line);
#ifdef TCP_PAUSE_TEST_LISTENER
    if (! watch_eof)
        twfRequire(tcpAdapterStartRead(lineGetState(fixture.line, adapter)), "listener failed to await its read");
#else
    wioSetCallBackConnect(fixture.io, tcpconnectorOnOutBoundConnected);
    wioConnectCallBack(fixture.io);
#endif
    // Losing read interest is terminal, even when the socket has output
    // that an orderly close would otherwise retain under its deadline.
    blocked_write_fd = wioGetFD(fixture.io);
    sbuf_t *pending  = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufWrite(pending, "A", 1);
    sbufSetLength(pending, 1);
    submit(fixture.line, pending);
    twfRequire(wioGetWriteBufSize(fixture.io) == 1, "failed to arm a pending write");
    expectSocketFailure(fixture.io, 0);
    fail_read_registration = fixture.io;
    if (watch_eof)
    {
        lineSetWatchEOFWhilePaused(fixture.line, true);
        pauseAdapter(fixture.line);
        twfRequire(! tcpAdapterStartRead(lineGetState(fixture.line, adapter)),
                   "failed EOF registration reported success");
    }
    else
    {
        twfRequire(tunnelRetryPending(adapter, fixture.line, ! kWriteUpstream), "no read retry armed");
        resumeAdapter(fixture.line);
    }
    twfRequire(fail_read_registration == NULL && fixture.line->aborting,
               "failed read registration did not abort the line");
    requireFailedSocket(&fixture);
    twfRequire(! fixture.finishes && fixture.aborts == 1 && progressSocketClosed(&fixture),
               "failed read registration did not settle once");
    progressTeardown(&fixture);
}

#if ! defined(TCP_PAUSE_TEST_LISTENER) || defined(TCP_PAUSE_TEST_DIRECT)
static int startLoopbackBackend(struct sockaddr_in *address)
{
    const int backend = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    socklen_t size    = sizeof(*address);
    twfRequire(backend >= 0 && bind(backend, (struct sockaddr *) address, size) == 0 && listen(backend, 1) == 0 &&
                   getsockname(backend, (struct sockaddr *) address, &size) == 0,
               "failed to start private TCP backend");
    return backend;
}

static LineDnsResolveFn connector_dns_callback;
static line_t          *connector_dns_line;
static tunnel_t        *connector_dns_tunnel;
static void            *connector_dns_userdata;

int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *t, void *userdata);
int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *t, void *userdata)
{
    twfRequire(strcmp(domain, "connector.invalid") == 0 && service == NULL && socktype == SOCK_STREAM,
               "resolver fixture requested an unexpected DNS query");
    twfRequire(connector_dns_callback == NULL, "resolver repeated DNS before completion");
    connector_dns_callback = callback;
    connector_dns_line     = line;
    connector_dns_tunnel   = t;
    connector_dns_userdata = userdata;
    lineRef(line);
    return ARES_SUCCESS;
}

static void resolveConnectorLoopback(void)
{
    dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
    struct sockaddr_in *addr   = (struct sockaddr_in *) &answer.addr;
    addr->sin_family           = AF_INET;
    addr->sin_addr.s_addr      = htonl(INADDR_LOOPBACK);
    wloop_t *loop              = getWorkerLoop(lineGetWID(connector_dns_line));
    wloopEnterOperation();
    lineDeliverDnsResult(connector_dns_line,
                         connector_dns_tunnel,
                         connector_dns_callback,
                         connector_dns_userdata,
                         ARES_SUCCESS,
                         &answer,
                         1);
    lineUnref(connector_dns_line);
    connector_dns_callback = NULL;
    connector_dns_line     = NULL;
    wloopLeaveOperation(loop);
}
#endif

#ifndef TCP_PAUSE_TEST_LISTENER
static bool close_during_est;

static void connectorReplyToEst(tunnel_t *t, line_t *line)
{
    connectorEst(t, line);
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(wioCheckWriteComplete(ls->io) && ! writeHeld(line) && ! tunnelInputHeld(adapter, line, kWriteUpstream) &&
                   wioGetWriteCharge(ls->io) == 0 && progress_fixture->retries == 0,
               "connect drain retained an empty hold or ran the retry inside Est");
    if (close_during_est)
    {
        finishLine(line);
        twfRequire(lineIsAlive(line) && lineTunnelIsAttached(line, adapter),
                   "Est close reached the connector before Est returned");
        return;
    }
    sbuf_t *buf = twfTrackAcquired(sbufCreate(2));
    sbufWrite(buf, "BC", 2);
    sbufSetLength(buf, 2);
    short_write_fd = wioGetFD(progress_fixture->io);
    submit(line, buf);
    twfRequire(short_write_fd != -1, "Est reply wrote to the socket before Est returned");
}

static void connectBeforeReply(wevent_t *event)
{
    tcp_progress_fixture_t *fixture = weventGetUserdata(event);
    wioConnectCallBack(fixture->io);
    twfRequire(lineRunnableEventCount(fixture->line) != 0 && fixture->est_calls == 1 &&
                   ! tunnelInputReleasing(adapter, fixture->line, kWriteUpstream) && fixture->retries == 0,
               "connect callback consumed pressure before Est feedback");
}

static void runEstReplyCase(bool close_line, twf_adapter_entry_t entry)
{
    twfSetCase(close_line ? "connector Est closes before a pending retry"
                          : "connector Est writes a partial buffer before a pending retry");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    beginFixtureConnect(ls->io);
    neighbor->fnEstD        = connectorReplyToEst;
    close_during_est        = close_line;
    // Capacity pressure leaves socket space for the nested two-byte write during Est.
    const uint32_t body_bytes = 1;
    sbuf_t        *buf        = twfTrackAcquired(sbufCreate(kTcpWritePauseCharge));
    memorySet(sbufGetMutablePtr(buf), 'A', body_bytes);
    sbufSetLength(buf, body_bytes);
    submit(fixture.line, buf);
    twfRequire(writeHeld(fixture.line) && wioGetCallBackWrite(ls->io) != NULL,
               "connecting input did not hold the producer");
    awaitWrite(fixture.line, progressRetry);
    twf_adapter_yield_t test = {0};
    if (entry == kAdapterAfterYield)
        twfAdapterYieldStart(&test, kTunnelDispatchQuantum);
    if (entry == kAdapterDirect)
        wioConnectCallBack(fixture.io);
    else
    {
        wevent_t event = {.cb = connectBeforeReply, .userdata = &fixture};
        twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
                   "failed to dispatch connect");
    }
    if (entry == kAdapterAfterYield)
    {
        twfRequire(lineRunnableEventCount(fixture.line) != 0 &&
                       ! tunnelInputReleasing(adapter, fixture.line, kWriteUpstream) && fixture.retries == 0,
                   "yield let the connecting producer restart before its reply");
        twfAdapterYieldFinish(&test);
        discard wloopProcessEvents(fixture.env.loop, 0);
    }
    twfRequire(fixture.est_calls == 1 && fixture.retries == 0 && (close_line || writeHeld(fixture.line)),
               "Est reply lost its hold or triggered an early retry");
    if (close_line)
    {
        twfRequire(! lineIsAlive(fixture.line), "Est Finish left its owned line alive");
    }
    else
    {
        twfRequire(lineIsAlive(fixture.line) && short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 &&
                       wioGetCallBackWrite(ls->io) != NULL,
                   "Est partial write lost the existing producer hold");
        for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(wioCheckWriteComplete(fixture.io) && fixture.retries == 1 && ! writeHeld(fixture.line),
                   "Est partial write did not release its producer once after draining");
    }
    twfRequire(progressReadPeer(&fixture, 0, body_bytes) == body_bytes + (close_line ? 0 : 2),
               "Est reply changed the accepted FIFO bytes");
    progressTeardown(&fixture);
}

static void runConnectingSmallPartialCase(void)
{
    twfSetCase("small connecting FIFO partial drain creates no producer hold");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    beginFixtureConnect(ls->io);
    neighbor->fnEstD        = connectorEst;
    sbuf_t *buf             = twfTrackAcquired(sbufCreate(128 * 1024));
    sbufWrite(buf, "AB", 2);
    sbufSetLength(buf, 2);
    twfRequire(sbufGetQueueCharge(buf) < kTcpWritePauseCharge,
               "ordinary read allocation exceeds the retained-capacity Pause threshold");
    submit(fixture.line, buf);
    twfRequire(! writeHeld(fixture.line) && ! tunnelInputHeld(adapter, fixture.line, kWriteUpstream) &&
                   wioGetCallBackWrite(ls->io) != NULL,
               "small connecting input unexpectedly paused its producer");
    short_write_fd = wioGetFD(fixture.io);
    wioConnectCallBack(fixture.io);
    twfRequire(short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 && fixture.est_calls == 1 &&
                   fixture.retries == 0 && ! writeHeld(fixture.line) &&
                   ! tunnelInputHeld(adapter, fixture.line, kWriteUpstream) && wioGetCallBackWrite(ls->io) != NULL,
               "partial connecting drain changed the below-threshold notification policy");
    for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    char wire[2];
    twfRequire(wioCheckWriteComplete(fixture.io) && fixture.retries == 0 && ! writeHeld(fixture.line) &&
                   recv(fixture.peer, wire, sizeof(wire), MSG_DONTWAIT) == sizeof(wire) &&
                   memoryEqual(wire, "AB", sizeof(wire)),
               "small connecting drain emitted pressure without an earlier Pause or changed FIFO bytes");
    progressTeardown(&fixture);
}

static void runConnectingThresholdCase(bool reach_threshold)
{
    twfSetCase(reach_threshold ? "connecting FIFO pauses at exactly 4096 payload bytes"
                               : "4095 connecting payload bytes drain without a hold");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    beginFixtureConnect(ls->io);
    neighbor->fnEstD        = connectorEst;
    sbuf_t *first           = twfTrackAcquired(sbufCreate(64 * 1024));
    memorySet(sbufGetMutablePtr(first), 'A', 4095);
    sbufSetLength(first, 4095);
    submit(fixture.line, first);
    twfRequire(! writeHeld(fixture.line) && ! tunnelInputHeld(adapter, fixture.line, kWriteUpstream) &&
                   wioGetCallBackWrite(ls->io) != NULL && wioGetWriteBufSize(ls->io) == 4095,
               "4095 connecting payload bytes paused before the payload watermark");
    if (reach_threshold)
    {
        sbuf_t *last = twfTrackAcquired(sbufCreate(128 * 1024));
        sbufWrite(last, "A", 1);
        sbufSetLength(last, 1);
        submit(fixture.line, last);
        awaitWrite(fixture.line, progressRetry);
        twfRequire(writeHeld(fixture.line) && wioGetCallBackWrite(ls->io) != NULL && wioGetWriteBufSize(ls->io) == 4096,
                   "4096 connecting payload bytes did not hold the producer");
    }
    const size_t body_bytes = reach_threshold ? 4096 : 4095;
    wioConnectCallBack(fixture.io);
    size_t received = progressReadPeer(&fixture, 0, body_bytes);
    for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
    {
        discard wloopProcessEvents(fixture.env.loop, 0);
        received = progressReadPeer(&fixture, received, body_bytes);
    }
    twfRequire(wioCheckWriteComplete(fixture.io) && received == body_bytes && fixture.est_calls == 1 &&
                   ! writeHeld(fixture.line) && fixture.retries == reach_threshold,
               "connecting FIFO changed bytes or retained pressure after connection completion");
    twfRequire(wioCheckWriteComplete(ls->io) && wioGetCallBackWrite(ls->io) == NULL && wioGetWriteCharge(ls->io) == 0,
               "connecting FIFO completion left retained accounting or a producer hold");
    progressTeardown(&fixture);
}

static void runResolverPreEstCase(bool literal)
{
    twfSetCase(literal ? "literal resolver path admits real connector payload before transport Est"
                       : "DNS completion transfers older payload into real connector before transport Est");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, true);
    neighbor->fnEstD        = connectorEst;
    address_context_t *dest = lineGetDestinationAddressContext(fixture.line);
    if (literal)
        addresscontextSetIpAddress(dest, "127.0.0.1");
    else
        addresscontextDomainSet(dest, "connector.invalid", 17);
    addresscontextSetPort(dest, 443);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    connector_dns_callback = NULL;
    tunnelNextUpstreamInit(neighbor, fixture.line);
    sbuf_t *first = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufWrite(first, "A", 1);
    sbufSetLength(first, 1);
    submit(fixture.line, first);
    if (! literal)
    {
        twfRequire(fixture.init_calls == 0 && fixture.est_calls == 0 && connector_dns_callback != NULL &&
                       writeHeld(fixture.line) && ! lineTunnelIsAttached(fixture.line, adapter),
                   "DNS-pending payload reached a connector before adjacent Init");
        twfRequireLineStateZeroed(fixture.line, adapter, "connector state changed before adjacent Init");
        resolveConnectorLoopback();
    }
    adapter_lstate_t *ls = lineGetState(fixture.line, adapter);
    twfRequire(fixture.init_calls == 1 && fixture.est_calls == 0 && ! wioCheckWriteComplete(ls->io) &&
                   write_queue_size(&ls->io->write_queue) == 1 && wioGetWriteCharge(ls->io) > 0 &&
                   wioGetCallBackWrite(ls->io) != NULL && ! tunnelInputHeld(adapter, fixture.line, kWriteUpstream) &&
                   ! writeHeld(fixture.line),
               "initialized connector did not admit DNS/literal payload before Est");
    sbuf_t *second = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufWrite(second, "B", 1);
    sbufSetLength(second, 1);
    submit(fixture.line, second);
    twfRequire(write_queue_size(&ls->io->write_queue) == 2, "admitted connecting payload was lost before Est");
    wioSetCallBackConnect(fixture.io, tcpconnectorOnOutBoundConnected);
    wioConnectCallBack(fixture.io);
    char received[2];
    twfRequire(recv(fixture.peer, received, sizeof(received), 0) == sizeof(received) &&
                   memoryEqual(received, "AB", 2) && fixture.est_calls == 1 && ! writeHeld(fixture.line),
               "connect completion lost FIFO, Est or pressure release through resolver");
    twfRequire(wioCheckWriteComplete(ls->io) && wioGetWriteCharge(ls->io) == 0,
               "connector completion left pending accounting");
    progressTeardown(&fixture);
}

static unsigned late_init_finishes;
static bool     capture_connect_socket;
static int      created_connect_fd;

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol);

int __wrap_socket(int domain, int type, int protocol)
{
    if (! capture_connect_socket || domain != AF_INET || type != SOCK_STREAM)
        return __real_socket(domain, type, protocol);

    // An IPv4 connect on this local socket fails synchronously without network access.
    int fds[2];
    twfRequire(created_connect_fd == -1, "late Init created more than one connector socket");
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) == 0, "late Init socketpair");
    close(fds[1]);
    created_connect_fd = fds[0];
    return created_connect_fd;
}

static bool prepareLoopback(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *user_lstate)
{
    discard                                resolver;
    discard                                owner;
    discard                                line;
    tcpconnector_prepared_connection_t    *prepared = user_lstate;
    prepared->socket_options.fwmark                 = kFwMarkInvalid;
    return true;
}

static const char greeting[] = "HELLO";

static input_result_t connectorGreeting(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t                 *buf     = inputTake(input);
    tcp_progress_fixture_t *fixture = progress_fixture;
    twfRequire(t == neighbor && line == fixture->line && fixture->est_calls == 1,
               "connector greeting arrived on the wrong line or before Est");
    const size_t length = sbufGetLength(buf);
    twfRequire(! sbufIsSplice(buf) && length <= sizeof(greeting) - 1 - fixture->greeting_bytes &&
                   memoryEqual(sbufGetRawPtr(buf), greeting + fixture->greeting_bytes, length),
               "connector changed or duplicated the greeting");
    fixture->greeting_bytes += length;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void startAndResumeConnector(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamInit(t, line);
    tunnelHoldDownstreamInput(t, line);
    tunnelReleaseDownstreamInput(t, line);
}

typedef enum greeting_mode_e
{
    kGreetingOrdinary,
    kGreetingEarlyResume,
    kGreetingYieldedResume,
    kGreetingHeldPause
} greeting_mode_t;

static void runConnectorGreetingCase(greeting_mode_t mode)
{
    static const char *const names[] = {
        [kGreetingOrdinary]      = "connector delivers the first peer bytes after Est",
        [kGreetingEarlyResume]   = "release during connect preserves the first peer bytes",
        [kGreetingYieldedResume] = "yielded release during connect preserves the first peer bytes",
        [kGreetingHeldPause]     = "a hold across Est delays the first read until release",
    };
    twfSetCase(names[mode]);
    tcp_progress_fixture_t fixture;
    progressSetupTunnels(&fixture, true);
    twfRequire(wloopPrepareWakeup(fixture.env.loop), "failed to prepare connector fixture wakeup");
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    const int          backend = startLoopbackBackend(&address);
    domainresolverTunnelSetPrepareHook(
        fixture.resolver, adapter, sizeof(tcpconnector_prepared_connection_t), prepareLoopback, NULL);
    adapter_tstate_t *ts       = tunnelGetState(adapter);
    ts->domain_resolver.instance = fixture.resolver;
    adapter->fnInitU           = tcpconnectorTunnelUpstreamInit;
    neighbor->fnEstD           = connectorEst;
    neighbor->fnPayloadD       = connectorGreeting;
    fixture.chain              = bindAdapter(fixture.resolver);
    fixture.line               = twfObservedLine(neighbor);
    address_context_t *dest    = lineGetDestinationAddressContext(fixture.line);
    addresscontextSetIpAddress(dest, "127.0.0.1");
    addresscontextSetPort(dest, ntohs(address.sin_port));
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);

    if (mode == kGreetingYieldedResume)
    {
        // Reverse from a creator callback. The queued Init inherits the
        // latest state when its branch opens after the worker yield.
        twf_adapter_yield_t test = {0};
        twfAdapterYieldStart(&test, 1);
        neighbor->fnEstD = startAndResumeConnector;
        tunnelDownstreamEst(neighbor, fixture.line);
        neighbor->fnEstD = connectorEst;
        twfRequire(lineRunnableEventCount(fixture.line) == 1, "connector startup missed the worker yield");
        discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(lineRunnableEventCount(fixture.line) == 0, "connector startup did not drain");
        twfAdapterYieldFinish(&test);
    }
    else if (mode == kGreetingEarlyResume)
        startAndResumeConnector(neighbor, fixture.line);
    else
    {
        tunnelNextUpstreamInit(neighbor, fixture.line);
        if (mode == kGreetingHeldPause)
            tunnelHoldDownstreamInput(neighbor, fixture.line);
    }

    twfRequire(lineCanStartWork(fixture.line, adapter), "connector did not start");
    adapter_lstate_t *ls = lineGetState(fixture.line, adapter);
    fixture.io           = ls->io;
    fixture.fd           = wioGetFD(fixture.io);
    neighbor->fnFinishD  = progressFinish;
    twfRequire(wioIsOpened(fixture.io) && ! wioIsConnected(fixture.io) && fixture.est_calls == 0 &&
                   tunnelConsumerPaused(adapter, fixture.line, false) == (mode == kGreetingHeldPause),
               "unexpected pressure or connect completion before polling");
    const bool early_read = (fixture.io->events & WW_READ) != 0;

    // Wait for the peer and its greeting without dispatching connect readiness.
    struct pollfd ready = {.fd = backend, .events = POLLIN};
    twfRequire(poll(&ready, 1, 1000) == 1 && (ready.revents & POLLIN), "backend did not receive a connection");
    fixture.peer = accept4(backend, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    close(backend);
    const size_t bytes = sizeof(greeting) - 1;
    twfRequire(fixture.peer >= 0 && send(fixture.peer, greeting, bytes, 0) == (ssize_t) bytes,
               "backend failed to send its greeting");
    ready.fd = wioGetFD(fixture.io);
    twfRequire(poll(&ready, 1, 1000) == 1 && (ready.revents & POLLIN),
               "greeting was not ready before the connect poll");
    if (mode == kGreetingHeldPause)
    {
        for (unsigned i = 0; i < 32 && fixture.est_calls == 0; ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(fixture.est_calls == 1 && fixture.greeting_bytes == 0 && ! (fixture.io->events & WW_READ),
                   "connect completion ignored Pause");
        tunnelReleaseDownstreamInput(neighbor, fixture.line);
    }
    for (unsigned i = 0; i < 32 && fixture.greeting_bytes < bytes; ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequireEqualU32(fixture.est_calls, 1, "expected exactly one connector Est");
    twfRequireEqualU32(fixture.greeting_bytes, bytes, "connector lost initial peer bytes");
    twfRequire(! early_read, "connector armed reads before connect completion");
    twfRequire(fixture.finishes == 0, "connector closed during the greeting");
    progressTeardown(&fixture);
}

static void lateInitFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "late Init finished the wrong neighbor");
    twfRequireLineStateZeroed(line, adapter, "late Init notified its owner before cleanup");
    twfRequire(lineIsAlive(line) && ! lineTunnelIsAttached(line, adapter),
               "late Init did not retire the refusing connector");
    ++late_init_finishes;
}

static void runLateInitCase(void)
{
    for (unsigned stage = 0; stage < 5; ++stage)
    {
        twfSetCase(stage < 3
                       ? "TcpConnector refuses late resolver Init before and after worker drain"
                       : (stage == 3 ? "TcpConnector settles a refused idle timer after socket setup"
                                     : "TcpConnector publishes the admitted table and settles a refused connect"));
        twf_worker_env_t env;
        twfWorkerEnvSetup(&env, 4096, 64);
        twfRequire(wloopPrepareWakeup(env.loop), "failed to prepare connector fixture wakeup");
        adapter                 = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
        neighbor                = tunnelCreate(NULL, 0, 0);
        node_t    resolver_node = nodeDomainResolverGet();
        tunnel_t *resolver      = resolver_node.createHandle(&resolver_node);
        twfRequire(adapter != NULL && neighbor != NULL && resolver != NULL, "late Init fixture creation failed");
        domainresolverTunnelSetPrepareHook(
            resolver, adapter, sizeof(tcpconnector_prepared_connection_t), prepareLoopback, NULL);
        adapter->fnInitU              = tcpconnectorTunnelUpstreamInit;
        neighbor->fnFinishD           = lateInitFinish;
        adapter_tstate_t   *ts        = tunnelGetState(adapter);
        local_idle_table_t *tables[1] = {stage < 2 ? localIdleTableCreate(env.loop) : NULL};
        ts->idle_tables               = tables;
        ts->domain_resolver.instance  = resolver;
        tunnel_chain_t    *chain      = bindAdapter(resolver);
        line_t            *line       = twfObservedLine(neighbor);
        address_context_t *dest       = lineGetDestinationAddressContext(line);
        addresscontextSetIpAddress(dest, "127.0.0.1");
        addresscontextSetPort(dest, 443);
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);

        if (stage < 3)
        {
            wloopRequestQuiesce(env.loop);
            tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleOwnedChildStop());
            wloopQuiesceNormalWork(env.loop);
            if (stage == 0)
                tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleOwnedChildStop());
        }
        else if (stage == 3)
            idle_timer_action = kIdleTimerRefuse;
        local_idle_table_t *old_table = tables[0];
        uint32_t            ios       = wloopNIOS(env.loop);
        late_init_finishes            = 0;
        capture_connect_socket        = true;
        created_connect_fd            = -1;
        // Quiescence rejects Init before socket creation. A live dial can
        // independently lose its idle timer or its socket.
        wloopEnterOperation();
        tunnelNextUpstreamInit(neighbor, line);
        if (stage < 3)
        {
            twfRequire(! lineTunnelIsAttached(line, resolver) && ! lineTunnelIsAttached(line, adapter),
                       "late Init entered a quiescing worker");
            tunnelCloseFrom(neighbor, line);
        }
        else if (stage == 4)
            twfRequire(line->aborting && localidletableGetItemCount(tables[0]) == 0 && late_init_finishes == 0 &&
                           ! lineRunnableEventCount(line),
                       "synchronous connect refusal left the adapter waiting for socket notification");
        wloopLeaveOperation(env.loop);
        capture_connect_socket = false;
        twfRequire(idle_timer_action == kIdleTimerNormal, "Init did not reach its first idle timer admission");
        // A pre-attachment refusal closes an unused dial normally. Socket
        // loss after attaching the callbacks aborts without Finish.
        const unsigned expected_finishes = stage == 3;
        twfRequire(late_init_finishes == expected_finishes && (created_connect_fd >= 0) == (stage >= 3),
                   "wrong close path or socket creation during Init");
        wloopBeginQuiesce(env.loop);
        tunnelDispatchQuiesce(&env.worker);
        tunnelDispatchDrain(&env.worker);
        twfRequire(! lineIsAlive(line) && late_init_finishes == expected_finishes && twfLineRefCount(line) == 1,
                   "drain generated ordinary Finish or retained the borrowed line");
        twfRequireLineStateZeroed(line, resolver, "late Init left resolver state alive");
        twfRequire((stage == 4 ? tables[0] != NULL : tables[0] == old_table) &&
                       (tables[0] == NULL || localidletableGetItemCount(tables[0]) == 0) && wloopNIOS(env.loop) == ios,
                   "late Init retained an unexpected idle table, item or socket watcher");
        twfRequire(created_connect_fd < 0 || (fcntl(created_connect_fd, F_GETFD) == -1 && errno == EBADF),
                   "late Init retained its transient connector descriptor");
        twfReleaseObservedLine(line);
        tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleOwnedChildStop());
        wloopQuiesceNormalWork(env.loop);
        tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleOwnedChildStop());
        twfRequire(tables[0] == NULL && wloopNTimers(env.loop) == 0 && late_init_finishes == expected_finishes,
                   "connector Stop retained a timer or repeated borrowed Finish");
        twfChainDestroy(chain);
        resolver->onDestroy(resolver, wwLifecycleStartupRollback());
        memoryFree(resolver_node.type);
        tunnelDestroy(adapter);
        tunnelDestroy(neighbor);
        twfWorkerEnvTeardown(&env);
    }
}
#endif

#ifdef TCP_PAUSE_TEST_LISTENER
static line_t  *expected_line;
static char   accepted_log[1024];
static size_t   accepted_log_length;
static unsigned accepted_results_destroyed;
static unsigned accepted_finishes;
static wio_t   *observed_read_io;
static unsigned observed_read_starts;

int __real_wioRead(wio_t *io);
int __wrap_wioRead(wio_t *io);
int __wrap_wioRead(wio_t *io)
{
    if (io == observed_read_io)
        ++observed_read_starts;
    return __real_wioRead(io);
}
#ifdef TCP_PAUSE_TEST_DIRECT
static bool observe_direct_accept;
#endif

static void captureAcceptedLog(int level, const char *message, int length)
{
    discard level;
    if (length <= 0)
        return;
    const size_t copy = min((size_t) length, sizeof(accepted_log) - accepted_log_length - 1);
    memoryCopy(accepted_log + accepted_log_length, message, copy);
    accepted_log_length += copy;
    accepted_log[accepted_log_length] = '\0';
}

void __wrap_socketacceptresultDestroy(socket_accept_result_t *result);
void __wrap_socketacceptresultDestroy(socket_accept_result_t *result)
{
#ifdef TCP_PAUSE_TEST_DIRECT
    if (observe_direct_accept)
    {
        /* Observe the allocated line even when Init fails synchronously. */
        tcplistener_lstate_t *ls = weventGetUserdata(result->io);
        twfRequire(ls != NULL, "direct accept refused before line allocation");
        expected_line = ls->line;
        twfRequire(! tunnelDispatchCanStartRoot(expected_line), "listener setup ran outside a dispatcher frame");
        twfRequire(lineCanStartWork(expected_line, result->tunnel) &&
                       ! lineTunnelIsAttached(expected_line, result->tunnel->next),
                   "accepted line did not start with only the listener attached");
        lineRef(expected_line);
    }
#endif
    ++accepted_results_destroyed;
    memoryFree(result);
}

#ifdef TCP_PAUSE_TEST_DIRECT
typedef enum direct_close_e
{
    kDirectRefuseInit,
    kDirectFailDns,
    kDirectStopResolving,
    kDirectReplay,
    kDirectSingleWrite,
    kDirectSingleWriteYield,
    kDirectPausedSocket,
    kDirectEOFDuringReplay,
    kDirectResetDuringReplay,
    kDirectEOFDuringDNS,
    kDirectResetDuringDNS,
    kDirectEmptyDuringDNS,
    kDirectDeadlineDuringDNS,
    kDirectBothEOF
} direct_close_t;

// For the controlled DNS fixture only, feed the real connector a socketpair.
// Its owner still installs a watcher, completes the pending connect through
// NIO and writes every upload byte into a separate peer descriptor.
static bool     direct_test_active;
static int      direct_dial_fd = -1;
static int      direct_peer    = -1;
static unsigned direct_dials;

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol);
int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __real_getpeername(int fd, struct sockaddr *addr, socklen_t *len);
int __wrap_getpeername(int fd, struct sockaddr *addr, socklen_t *len);
int __wrap_socket(int domain, int type, int protocol)
{
    if (! direct_test_active || domain != AF_INET || type != SOCK_STREAM)
        return __real_socket(domain, type, protocol);
    twfRequire(direct_dials++ == 0, "TCP resolver started a second dial");
    if (! controlled_pair)
        return __real_socket(domain, type, protocol);
    int fds[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) == 0, "direct TCP dial pair");
    direct_dial_fd = fds[0];
    direct_peer    = fds[1];
    return direct_dial_fd;
}
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (fd != direct_dial_fd)
        return __real_connect(fd, addr, len);
    const struct sockaddr_in *target = (const struct sockaddr_in *) addr;
    twfRequire(len == sizeof(*target) && target->sin_family == AF_INET &&
                   target->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(target->sin_port) == 443,
               "late DNS answer did not reach the selected target");
    errno = EINPROGRESS;
    return -1;
}
int __wrap_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (fd != direct_dial_fd)
        return __real_getpeername(fd, addr, len);
    struct sockaddr_in target = {
        .sin_family = AF_INET, .sin_port = htons(443), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    twfRequire(*len >= sizeof(target), "undersized controlled TCP peer");
    memoryCopy(addr, &target, sizeof(target));
    *len = sizeof(target);
    return 0;
}

static int acceptDirectBackend(int backend)
{
    const int peer = controlled_pair ? direct_peer : accept4(backend, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    twfRequire(peer >= 0 && direct_dials == 1, "missing connector dial");
    direct_peer = -1;
    return peer;
}

static void notifyDirectEOF(wio_t *io)
{
    // A paused source cannot discover EOF via a read. No unread byte
    // precedes this explicit owner notification in the fixture.
    wloop_t *loop = weventGetLoop(io);
    wloopEnterOperation();
    wioHandleReadEOF(io);
    wloopLeaveOperation(loop);
}

static void readDirectUpload(wloop_t *loop, int peer, size_t count, bool suffix, bool closed)
{
    uint8_t      bytes[kTcpWritePauseBytes + 1];
    const size_t expected = count + suffix;
    size_t       received = 0;
    for (unsigned i = 0; i < 100 && received < expected; ++i)
    {
        const ssize_t n = recv(peer, bytes + received, expected - received, MSG_DONTWAIT);
        if (n > 0)
            received += (size_t) n;
        else
        {
            twfRequire(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK), "backend lost an accepted upload");
            discard wloopProcessEvents(loop, 10);
        }
    }
    twfRequire(received == expected && (! suffix || bytes[count] == 'B'), "blocked TCP upload did not survive EOF");
    for (size_t i = 0; i < count; ++i)
        twfRequire(bytes[i] == 'A', "TCP upload order changed");
    if (closed)
    {
        ssize_t tail = -1;
        for (unsigned i = 0; i < 100 && tail < 0; ++i)
        {
            tail = recv(peer, bytes, 1, MSG_DONTWAIT);
            if (tail < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                discard wloopProcessEvents(loop, 1);
        }
        twfRequire(tail == 0, "upload was duplicated or close never reached the backend");
    }
}

static unsigned direct_est_calls;

static void observeDirectEst(tunnel_t *listener, line_t *line)
{
    twfRequire(line == expected_line && line->creator == listener, "Est reached the wrong accepted line");
    ++direct_est_calls;
}

static void resolveBeforeDispatchWake(void *userdata)
{
    worker_t *worker = userdata;
    twfRequire(wloopDeferPending(&worker->dispatch.wake), "DNS result missed the pending worker wake");
    resolveConnectorLoopback();
}

static void resolveDuringOtherLineYield(line_t *line)
{
    worker_t *worker = getCurrentWorker();
    twf_adapter_yield_t test   = {0};

    /* Start the connection after polling, before the worker drains the
     * queued events. Connect readiness cannot win until the next poll. */
    wloop_deferred_t dns = {0};
    twfRequire(wloopDefer(worker->loop, &dns, resolveBeforeDispatchWake, worker), "could not schedule DNS answer");
    twfAdapterYieldStart(&test, kTunnelDispatchQuantum - 1);
    twfRequire(lineRunnableEventCount(line) == 0, "only the unrelated line should have pending dispatch");
    discard wloopProcessEvents(worker->loop, 0);
    twfRequire(! wloopDeferPending(&dns), "worker missed DNS during the yield");
    twfAdapterYieldFinish(&test);
}

/* DNS starts replay. The first connecting write holds the resolver's
 * next queued input immediately, before that input can reach the socket. */
static void checkDirectionalReplay(tunnel_t *listener, line_t *line, wio_t *io, int backend, direct_close_t mode)
{
    tunnel_t             *resolver  = listener->next;
    tunnel_t             *connector = resolver->next;
    wloop_t              *loop      = getWorkerLoop(lineGetWID(line));
    const bool            single    = mode == kDirectSingleWrite || mode == kDirectSingleWriteYield;
    if (mode == kDirectSingleWriteYield)
        resolveDuringOtherLineYield(line);
    else
        resolveConnectorLoopback();
    if (mode != kDirectPausedSocket)
    {
        tcpconnector_lstate_t *out = lineGetState(line, connector);
        twfRequire(lineCanStartWork(line, connector) && wioGetWriteBufSize(out->io) == kTcpWritePauseBytes &&
                       write_queue_size(&out->io->write_queue) == 1 && wioGetCallBackWrite(out->io) != NULL &&
                       direct_est_calls == 0,
                   "the connecting socket did not retain the first write and request Pause");
        twfRequire(tunnelConsumerPaused(listener, line, true) && ! (io->events & WW_READ),
                   "listener restarted while connector Pause was held");
        twfRequire(lineQueuedPayloadCount(line, true) == (size_t) ! single &&
                       tunnelReceiverPayloadPending(resolver, line, true) == ! single &&
                       linePayloadParked(line, true) == ! single,
                   "the DNS upload did not park exactly the unsent suffix");
        if (! single)
            short_write_fd = wioGetFD(out->io); // Keep the hold across Est.
    }
    /* Est and the release of the final replay hold can span separate turns. */
    for (unsigned i = 0; i < 100 && lineCanStartWork(line, listener) &&
                         (direct_est_calls == 0 || (single && tunnelConsumerPaused(listener, line, true)));
         ++i)
        discard wloopProcessEvents(loop, 10);
    twfRequire(lineCanStartWork(line, listener) && direct_est_calls == 1 && lineTunnelIsAttached(line, connector),
               "connector Est did not reach the listener exactly once");
    const int peer = acceptDirectBackend(backend);

    if (! single && mode != kDirectPausedSocket)
        twfRequire(short_write_fd == -1 && tunnelConsumerPaused(listener, line, true) &&
                       lineTunnelIsAttached(line, resolver) && linePayloadParked(line, true),
                   "Est skipped the blocked DNS backlog");

    const bool orderly = mode == kDirectEOFDuringReplay;
    const bool reset   = mode == kDirectResetDuringReplay;
    if (orderly)
    {
        notifyDirectEOF(io);
        twfRequire(! lineCanStartWork(line, listener) && lineIsAlive(line) && lineHasCloseDeadline(line),
                   "clean source EOF discarded a blocked suffix");
    }
    else if (reset)
    {
        wioCloseWithError(io, ECONNRESET);
        twfRequire(! lineIsAlive(line), "reset retained the resolver suffix");
    }
    else if (mode == kDirectReplay)
    {
        // A newer Pause in the same outer operation must defeat the scheduled
        // replay. The actual write completion then releases this hold.
        wloopEnterOperation();
        tunnelReleaseUpstreamInput(connector, line);
        tunnelHoldUpstreamInput(connector, line);
        wloopLeaveOperation(loop);
        twfRequire(lineCanStartWork(line, listener) && tunnelConsumerPaused(listener, line, true) &&
                       tunnelInputHeld(connector, line, true) && tunnelReceiverPayloadPending(resolver, line, true),
                   "replay ignored a newer Pause");
    }
    if (orderly)
        for (unsigned i = 0; i < 100 && lineIsAlive(line); ++i)
            discard wloopProcessEvents(loop, 10);
    if (! orderly && ! reset)
        for (unsigned i = 0; i < 100 && lineCanStartWork(line, listener) && tunnelConsumerPaused(listener, line, true);
             ++i)
            discard wloopProcessEvents(loop, 10);
    if (! orderly && ! reset)
        twfRequire(lineCanStartWork(line, listener) && ! tunnelConsumerPaused(listener, line, true) &&
                       (io->events & WW_READ) && tunnelIsTransparentForLine(resolver, line) &&
                       lineTunnelIsAttached(line, resolver) && ! lineCanStartWork(line, resolver) &&
                       lineCanStartWork(line, connector),
                   "replay did not make the resolver transparent and restart reads");
    twfRequireLineStateZeroed(line, resolver, "completed replay retained resolver state");

    readDirectUpload(loop, peer, reset ? 1 : kTcpWritePauseBytes, mode == kDirectReplay || orderly, orderly || reset);
    close(peer);
    for (unsigned i = 0; i < 100 && lineIsAlive(line); ++i)
        discard wloopProcessEvents(loop, 10);
}

static void readExactThenEOF(int peer, const char *expected);

static void checkCrossedEOF(tunnel_t *listener, tunnel_t *connector, line_t *line, wio_t *client, int backend,
                            int source)
{
    resolveConnectorLoopback();
    wloop_t *loop = getCurrentWorkerLoop();
    for (unsigned i = 0; i < 32 && ! direct_est_calls; ++i)
        discard wloopProcessEvents(loop, 10);
    twfRequire(direct_est_calls == 1 && lineCanStartWork(line, listener) && lineCanStartWork(line, connector),
               "crossed EOF requires both attached TCP adapters");
    int                    peer   = acceptDirectBackend(backend);
    tcpconnector_lstate_t *out    = lineGetState(line, connector);
    wio_t                 *target = out->io;
    const int              fds[2] = {wioGetFD(client), wioGetFD(target)};
    for (unsigned up = 0; up < 2; ++up)
    {
        blocked_write_fd = fds[up];
        for (unsigned n = 0; n < 2; ++n)
        {
            sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
            sbufAppendBytesInPlace(buf, (up ? "AB" : "XY") + n, 1);
            if (up)
                tunnelNextUpstreamPayload(listener, line, buf);
            else
                tunnelPrevDownstreamPayload(connector, line, buf);
        }
        twfRequire(lineQueuedPayloadCount(line, up) == 1 && linePayloadParked(line, up),
                   "a direction did not retain the earlier TCP writes");
    }
    wloopEnterOperation();
    wioHandleReadEOF(target);
    wioHandleReadEOF(client);
    for (unsigned up = 0; up < 2; ++up)
    {
        sbuf_t *late = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufAppendBytesInPlace(late, "!", 1);
        twfRequire(tunnelSubmitPayload(up ? listener : connector, line, up, late, NULL, NULL) == kTunnelPayloadRefused,
                   "late write crossed a sealed TCP edge");
    }
    wloopLeaveOperation(loop);
    for (unsigned i = 0; i < 64 && lineIsAlive(line); ++i)
        discard wloopProcessEvents(loop, 10);
    twfRequire(! lineIsAlive(line) && ! wioExists(loop, fds[0]) && ! wioExists(loop, fds[1]),
               "simultaneous clean EOF leaked an adapter or lingered for input");
    readExactThenEOF(source, "XY");
    readExactThenEOF(peer, "AB");
    close(peer);
}

static void runDirectionalPair(direct_close_t mode)
{
    static const char *const names[] = {
        [kDirectRefuseInit]        = "TCP connector refuses Init",
        [kDirectFailDns]           = "TCP lookup failure closes only attached nodes",
        [kDirectStopResolving]     = "TCP Stop retires a DNS-pending line",
        [kDirectReplay]            = "TCP resolver replays, forwards transparently and closes from the connector",
        [kDirectSingleWrite]       = "TCP resolver holds one threshold write through connect",
        [kDirectSingleWriteYield]  = "TCP resolver waits for last-write Pause across an unrelated worker yield",
        [kDirectPausedSocket]      = "TCP listener leaves bytes on the socket during the DNS wait",
        [kDirectEOFDuringReplay]   = "TCP clean EOF during replay preserves the accepted upload",
        [kDirectResetDuringReplay] = "TCP reset during replay discards the unsent suffix",
        [kDirectEOFDuringDNS]      = "TCP EOF during DNS dials once for accepted input without Est",
        [kDirectResetDuringDNS]    = "TCP reset during DNS cancels the accepted upload",
        [kDirectEmptyDuringDNS]    = "TCP EOF without input cancels the unused lookup",
        [kDirectDeadlineDuringDNS] = "a late DNS answer cannot revive an expired TCP upload",
        [kDirectBothEOF]           = "both TCP sockets see EOF with accepted writes still waiting",
    };
    twfSetCase(names[mode]);
    const bool single = mode == kDirectSingleWrite || mode == kDirectSingleWriteYield || mode == kDirectPausedSocket;
    twf_worker_env_t env;
    if (single)
        twfWorkerEnvSetupWithSmallBuffers(&env, kTcpWritePauseBytes, kTcpWritePauseBytes, 64);
    else
        twfWorkerEnvSetup(&env, 4096, 64);
    twfRequire(wloopPrepareWakeup(env.loop), "failed to prepare direct-path wakeup");
    GSTATE.domain_strategy       = kDsPreferIpV4;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    twfRequire(socketmanagerCreate() != NULL, "failed to create direct TCP SocketManager");

    /* Only the namespace fixture starts a real TCP endpoint. SocketManager
     * registers the listener without binding its configured port. */
    int                backend = -1;
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    const bool         replay =
        single || mode == kDirectReplay || mode == kDirectEOFDuringReplay || mode == kDirectResetDuringReplay;
    const bool dial = replay || mode == kDirectEOFDuringDNS || mode == kDirectBothEOF;
    if (! controlled_pair && dial)
        backend = startLoopbackBackend(&address);

    node_t source = nodeTcpListenerGet(), destination = nodeTcpConnectorGet();
    source.name = (char *) "in";
    source.next = (char *) "out";
    source.node_settings_json =
        cJSON_Parse("{\"address\":\"127.0.0.1\",\"port\":1234,\"linger-on-normal-close\":false}");
    destination.name = (char *) "out";
    destination.node_settings_json =
        cJSON_Parse("{\"address\":\"connector.invalid\",\"linger-on-normal-close\":false,\"nodelay\":false}");
    cJSON_AddNumberToObject(destination.node_settings_json, "port", backend < 0 ? 443 : ntohs(address.sin_port));
    if (mode == kDirectRefuseInit)
        cJSON_AddItemToObject(destination.node_settings_json, "dns-behaviour", cJSON_Parse("{\"resolve\":false}"));
    twfRequire(nodemanagerCreateTunnelInstance(&source) && source.instance, "direct TCP listener construction failed");
    twfRequire(nodemanagerCreateTunnelInstance(&destination) && destination.instance,
               "direct TCP connector construction failed");
    tunnel_t *listener  = source.instance;
    tunnel_t *connector = destination.instance;
    // Observe the event where the listener normally consumes it.
    direct_est_calls      = 0;
    listener->fnEstD      = observeDirectEst;
    source.hash_name      = calcHashBytes(source.name, stringLength(source.name));
    source.hash_next = destination.hash_name = calcHashBytes(destination.name, stringLength(destination.name));
    tunnel_t       *roots[]                  = {connector, listener};
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          count = 0;
    twfRequire(topologyBuild(roots, ARRAY_SIZE(roots), 1, chains, &count) && count == 1,
               "direct TCP graph assembly failed");
    tunnel_chain_t *chain = chains[0];
    twfRequire(tunnelchainFinalize(chain), "direct TCP graph validation failed");
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "direct TCP startup rejected the fixture");
    tunnel_t *resolver = listener->next;
    twfRequire(resolver != NULL && resolver != connector && resolver->next == connector,
               "direct TCP path omitted the private resolver");

    int sockets[2];
    if (single)
    {
        makeCloseLoopbackSockets(sockets);
        /* Wait for the whole threshold write before the first read. */
        const int low_water = kTcpWritePauseBytes;
        twfRequire(setsockopt(sockets[0], SOL_SOCKET, SO_RCVLOWAT, &low_water, sizeof(low_water)) == 0,
                   "failed to set the single-write low watermark");
    }
    else
        twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0, "direct socketpair failed");
    wio_t *io = wioGet(env.loop, sockets[0]);
    twfRequire(io != NULL, "direct accepted WIO missing");
    wioSetPeerAddr(io, (struct sockaddr *) &address, sizeof(address));
    wioDetach(io);
    socket_accept_result_t *accepted = memoryAllocateZero(sizeof(*accepted));
    accepted->io                     = io;
    accepted->tunnel                 = listener;
    accepted->real_localport         = 1234;
    wevent_t ev                      = {.loop = env.loop};
    weventSetUserData(&ev, accepted);
    expected_line         = NULL;
    direct_dials          = 0;
    direct_test_active    = true;
    observe_direct_accept = true;
    wloopInvokeNormalCallback(env.loop, acceptSocket, &ev);
    observe_direct_accept = false;
    line_t *line          = expected_line;
    twfRequire(line != NULL, "the direct TCP chain never reached Init");
    if (mode == kDirectRefuseInit)
        twfRequire(! lineIsAlive(line) && ! wioExists(env.loop, sockets[0]),
                   "connector refusal restarted accepted reads");
    else
    {
        twfRequire(lineCanStartWork(line, listener) && lineCanStartWork(line, resolver) &&
                       ! lineTunnelIsAttached(line, connector) && connector_dns_callback != NULL &&
                       connector_dns_line == line,
                   "DNS wait did not isolate the uninitialized connector");
        twfRequire(! (io->events & WW_READ), "DNS wait did not pause reads at Init");
        if (mode == kDirectBothEOF)
        {
            checkCrossedEOF(listener, connector, line, io, backend, sockets[1]);
            goto checked;
        }
        if (mode == kDirectPausedSocket)
        {
            uint8_t input[kTcpWritePauseBytes];
            memorySet(input, 'A', sizeof(input));
            twfRequire(send(sockets[1], input, sizeof(input), 0) == sizeof(input), "client threshold write failed");
            discard wloopProcessEvents(env.loop, 0);
            twfRequire(! tunnelPayloadPending(line, true), "paused listener pulled new input into dispatch");
        }
        else if (mode != kDirectEmptyDuringDNS)
        {
            // Input already in flight can reach the blocked receiver after Pause.
            sbuf_t *first = twfTrackAcquired(sbufCreate(kTcpWritePauseBytes));
            sbufSetLength(first, kTcpWritePauseBytes);
            memorySet(sbufGetMutablePtr(first), 'A', kTcpWritePauseBytes);
            tunnelNextUpstreamPayload(listener, line, first);
        }
        twfRequire(lineCanStartWork(line, listener) && ! (io->events & WW_READ),
                   "resolver hold did not stop the source before return");
        if (! single && mode != kDirectEmptyDuringDNS)
        {
            sbuf_t *last = bufferpoolGetSmallBuffer(env.pool);
            sbufSetLength(last, 1);
            sbufWrite(last, "B", 1);
            tunnelNextUpstreamPayload(listener, line, last);
        }
        if (replay)
            checkDirectionalReplay(listener, line, io, backend, mode);
        else if (mode >= kDirectEOFDuringDNS)
        {
            const bool pending = mode == kDirectEOFDuringDNS || mode == kDirectDeadlineDuringDNS;
            if (mode == kDirectResetDuringDNS)
                wioCloseWithError(io, ECONNRESET);
            else
                notifyDirectEOF(io);
            twfRequire(lineIsAlive(line) == pending && ! lineCanStartWork(line, listener) &&
                           ! wioExists(env.loop, sockets[0]) && ! direct_dials,
                       "source retirement lost a pending upload or started an early dial");
            if (pending)
                twfRequire(tunnelReceiverPayloadPending(resolver, line, true) && lineCanStartWork(line, resolver) &&
                               lineHasCloseDeadline(line),
                           "required DNS input lost ownership or the closing deadline");
            if (mode == kDirectDeadlineDuringDNS)
                test_clock_us = twfCloseDeadlineMS(line) * 1000;
            resolveConnectorLoopback();
            test_clock_us = 0;
            if (dial)
            {
                const int peer = acceptDirectBackend(backend);
                readDirectUpload(env.loop, peer, kTcpWritePauseBytes, true, true);
                close(peer);
            }
            twfRequire(! lineIsAlive(line) && ! direct_est_calls, "late DNS answered a retired TCP source");
        }
        else
        {
            if (mode == kDirectFailDns)
                lineDeliverDnsResult(
                    line, resolver, connector_dns_callback, connector_dns_userdata, ARES_ENOTFOUND, NULL, 0);
            else
            {
                wloopBeginQuiesce(env.loop);
                tunnelDispatchQuiesce(&env.worker);
                listener->onWorkerQuiesce(listener, 0, wwLifecycleOwnedChildStop());
                wloopQuiesceNormalWork(env.loop);
                tunnelDispatchDrain(&env.worker);
                listener->onWorkerStop(listener, 0, wwLifecycleOwnedChildStop());
            }
            twfRequire(! lineIsAlive(line) && twfLineRefCount(line) == 2, "pending DNS reference lost at close");
            lineUnref(connector_dns_line);
            connector_dns_callback = NULL;
        }
    }

checked:
    twfRequire(direct_dials == (unsigned) dial && direct_peer == -1 && ! connector_dns_callback,
               "TCP close duplicated a dial or leaked a pending lookup");
    direct_test_active = false;
    direct_dial_fd     = -1;
    if (backend >= 0)
        close(backend);
    twfRequire(! lineIsAlive(line) && twfLineRefCount(line) == 1, "direct TCP close retained a line");
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
    {
        twfRequire(! lineTunnelIsAttached(line, chain->tunnels.tuns[i]), "direct TCP close retained a participant");
        twfRequireLineStateZeroed(line, chain->tunnels.tuns[i], "direct TCP close retained participant state");
    }
    twfReleaseObservedLine(line);
    expected_line = NULL;
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "direct TCP line did not recycle");
    close(sockets[1]);
    connector->onWorkerStop(connector, 0, wwLifecycleOwnedChildStop());
    listener->onWorkerStop(listener, 0, wwLifecycleOwnedChildStop());
    socketmanagerDestroy();
    connector->onDestroy(connector, wwLifecycleStartupRollback());
    listener->onDestroy(listener, wwLifecycleStartupRollback());
    tunnelchainDestroy(chain);
    memoryFree(source.type);
    memoryFree(destination.type);
    cJSON_Delete(source.node_settings_json);
    cJSON_Delete(destination.node_settings_json);
    twfWorkerEnvTeardown(&env);
}
#endif

static void pauseDuringInit(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "accepted Init used the wrong neighbor");
    expected_line = line;
    lineRef(line);
    linePreferOrdinaryReadUpstream(line);
    tunnelHoldUpstreamInput(t, line);
    if (observed_read_io != NULL)
    {
        tunnelReleaseUpstreamInput(t, line);
        tunnelHoldUpstreamInput(t, line);
    }
    twfRequire(lineCanStartWork(line, adapter) && tunnelConsumerPaused(adapter, line, true) &&
                   ! tunnelRetryPending(adapter, line, true),
               "Init did not publish pressure synchronously or reentered the listener");
}

static void rejectDuringInit(tunnel_t *t, line_t *line)
{
    pauseDuringInit(t, line);
    finishLine(line);
}

static void replyDuringInit(tunnel_t *t, line_t *line)
{
    pauseDuringInit(t, line);
    expectSocketFailure(observed_read_io, EPIPE);
    sbuf_t *reply = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufAppendBytesInPlace(reply, "A", 1);
    tunnelPrevDownstreamPayload(t, line, reply);
    twfRequire(lineCanStartWork(line, adapter) && ! accepted_finishes, "reply reentered the listener during Init");
}

static void acceptDrainFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && line == expected_line, "accept drain finished the wrong line or neighbor");
    twfRequireLineStateZeroed(line, adapter, "accept drain sent Finish before clearing local state");
    ++accepted_finishes;
}

static void acceptAbortedCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    twfRequire(t == neighbor && line == expected_line && reason == kLineCleanupAbort &&
                   lineTunnelIsAttached(line, adapter),
               "forced drain did not visit the borrower before the listener");
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(ls->idle_handle != NULL && ! (wioGetEvents(ls->io) & WW_READ) &&
                   ! tunnelRetryPending(adapter, line, true),
               "worker drain restarted the socket or retained its read retry");
    ++accepted_finishes;
}

static void drainAcceptedLines(twf_worker_env_t *env)
{
    tunnelDispatchQuiesce(&env->worker);
    tcplistenerTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleOwnedChildStop());
    wloopQuiesceNormalWork(env->loop);
    tunnelDispatchDrain(&env->worker);
    tcplistenerTunnelOnWorkerStop(adapter, 0, wwLifecycleOwnedChildStop());
}

static void runAcceptedAdmissionCase(void)
{
    for (idle_timer_action_t stage = kIdleTimerNormal; stage <= kIdleTimerRequestStop; ++stage)
    {
        twfSetCase(stage == kIdleTimerNormal ? "a stopping TcpListener refuses a detached socket with an existing table"
                   : stage == kIdleTimerRefuse ? "TcpListener retires an attached socket on timer refusal"
                                               : "TcpListener completes an admitted accept after a stop request");
        twf_worker_env_t env;
        twfWorkerEnvSetup(&env, 4096, 64);
        twfRequire(wloopPrepareWakeup(env.loop), "failed to prepare listener fixture wakeup");
        adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
        neighbor = tunnelCreate(NULL, 0, 0);
        twfRequire(adapter != NULL && neighbor != NULL, "failed to create accept fixture");
        neighbor->fnInitU = pauseDuringInit;
        neighbor->fnFinishU = acceptDrainFinish;

        adapter_tstate_t   *ts        = tunnelGetState(adapter);
        local_idle_table_t *old_table = stage == kIdleTimerNormal ? localIdleTableCreate(env.loop) : NULL;
        local_idle_table_t *tables[1] = {old_table};
        ts->idle_tables               = tables;
        ts->initial_idle_timeout_ms   = 60000;
        tunnel_chain_t *chain         = bindAdapter(NULL);
        const size_t    lines         = masterpoolGetCheckedOut(chain->masterpool_line_pool);
        const size_t    wios          = masterpoolGetCheckedOut(env.wios_master);

        int sockets[2];
        twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "accept socketpair failed");
        wio_t     *io   = wioGet(env.loop, sockets[0]);
        sockaddr_u peer = {0};
        twfRequire(io != NULL && sockaddrSetIpAddressPort(&peer, "127.0.0.1", 1234) == 0,
                   "failed to adopt accepted WIO");
        wioSetPeerAddr(io, &peer.sa, (int) sockaddrLen(&peer));
        wioSetLocaladdr(io, &peer.sa, sockaddrLen(&peer));
        wioDetach(io);

        socket_accept_result_t *result = memoryAllocateZero(sizeof(*result));
        *result        = (socket_accept_result_t) {.io = io, .tunnel = adapter, .wid = 0, .real_localport = 1234};
        wevent_t event                 = {.loop = env.loop, .userdata = result, .cb = tcplistenerOnInboundConnected};
        expected_line  = NULL;
        accepted_results_destroyed = 0;
        accepted_finishes          = 0;

        if (stage == kIdleTimerNormal)
            tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleOwnedChildStop());
        idle_timer_action = stage;
        twfRequire(wloopPostEvent(env.loop, &event) && wloopProcessEvents(env.loop, 0) >= 0, "dispatch accept");
        twfRequire(idle_timer_action == kIdleTimerNormal && accepted_results_destroyed == 1,
                   "accept did not settle the transferred result at the requested checkpoint");
        if (stage == kIdleTimerRequestStop)
        {
            twfRequire(wloopQuiesceRequested(env.loop) && ! wloopIsQuiescing(env.loop) && expected_line &&
                           lineCanStartWork(expected_line, adapter) &&
                           tunnelRetryPending(adapter, expected_line, true) && tables[0] &&
                           localidletableGetItemCount(tables[0]) == 1 && wioExists(env.loop, sockets[0]),
                       "pending stop interrupted the admitted accept or lost its socket inventory");
            twfRequire(wloopProcessEvents(env.loop, 0) == 0 && wloopIsQuiescing(env.loop),
                       "stop did not close admission at the next checkpoint");
        }
        else
        {
            twfRequire(expected_line == NULL && tables[0] == old_table &&
                           (old_table == NULL || localidletableGetItemCount(old_table) == 0) &&
                           masterpoolGetCheckedOut(env.wios_master) == wios,
                       "accept refusal published a line, table, or retained WIO");
        }

        wloopBeginQuiesce(env.loop);
        drainAcceptedLines(&env);
        if (expected_line)
        {
            twfRequire(! lineIsAlive(expected_line), "Stop retained the admitted line");
            twfReleaseObservedLine(expected_line);
            expected_line = NULL;
        }
        twfRequire(accepted_finishes == 0, "accept refusal or forced drain emitted ordinary Finish");
        twfRequire(tables[0] == NULL && wloopNTimers(env.loop) == 0 &&
                       masterpoolGetCheckedOut(chain->masterpool_line_pool) == lines &&
                       fcntl(sockets[0], F_GETFD) == -1 && errno == EBADF,
                   "listener Stop retained an idle timer, owned line or accepted fd");

        close(sockets[1]);
        twfChainDestroy(chain);
        tunnelDestroy(adapter);
        tunnelDestroy(neighbor);
        twfWorkerEnvTeardown(&env);
    }
}

#ifdef TCP_PAUSE_TEST_MUX
#include "tcp_listener_mux_startup.h"
#endif

typedef enum accepted_init_e
{
    kAcceptedPause,
    kAcceptedReject,
    kAcceptedSocketLoss,
    kAcceptedStop
} accepted_init_t;

static void runAcceptedInitPauseCase(bool ipv6, twf_adapter_entry_t entry, accepted_init_t mode)
{
    twfSetCase(mode == kAcceptedReject       ? "TcpListener rejection cancels the startup read"
               : mode == kAcceptedSocketLoss ? "TcpListener socket loss cancels the startup read"
               : mode == kAcceptedStop       ? "TcpListener Stop cancels the pending first read"
               : ipv6 ? "TcpListener logs complete accepted IPv6 address and preserves Init Pause"
                      : "TcpListener preserves Pause received during accepted-line Init");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 64);
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "failed to create accepted-log fixture");
    loggerSetLevel(logger, LOG_LEVEL_DEBUG);
    loggerSetHandler(logger, captureAcceptedLog);
    accepted_log_length = 0;
    accepted_log[0]     = '\0';
    node_t source       = {.type = (char *) "TcpListener", .flags = kNodeFlagSupportsSplice};
    node_t sink         = {.type = (char *) "FixtureEndpoint", .flags = kNodeFlagSupportsSplice};
    adapter             = tunnelCreate(&source, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor            = tunnelCreate(&sink, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create accept fixture");
    accepted_finishes             = 0;
    neighbor->fnInitU             = mode == kAcceptedReject       ? rejectDuringInit
                                    : mode == kAcceptedSocketLoss ? replyDuringInit
                                                                  : pauseDuringInit;
    neighbor->fnFinishU           = acceptDrainFinish;
    if (mode == kAcceptedStop)
        neighbor->onLineCleanup = acceptAbortedCleanup;
    adapter_tstate_t   *ts        = tunnelGetState(adapter);
    local_idle_table_t *tables[1] = {NULL};
    ts->idle_tables               = tables;
    ts->initial_idle_timeout_ms   = 60000;
    tunnel_chain_t *chain         = bindAdapter(NULL);
    twfRequire(chain->supports_splice == WW_HAVE_SPLICE, "accept fixture lost splice support");
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "accept socketpair failed");
    // The listener discovers peer loss on its queued write before the next poll.
    if (mode == kAcceptedSocketLoss)
    {
        if (controlled_pair)
        {
            observed_write_fd   = sockets[0];
            observed_send_count = 0;
            fail_send_number    = 1;
        }
        else
            twfRequire(shutdown(sockets[1], SHUT_RD) == 0, "failed to shut down the accepted socket's peer");
    }
    wio_t     *io    = wioGet(env.loop, sockets[0]);
    sockaddr_u local = {0};
    twfRequire(sockaddrSetIpAddressPort(&local, ipv6 ? "2001:db8:1122:3344:5566:7788:99aa:bbcc" : "127.0.0.1", 4321) ==
                   0,
               "failed to build accepted local address");
    wioSetLocaladdr(io, &local.sa, sockaddrLen(&local));
    struct sockaddr_in peer = {
        .sin_family = AF_INET, .sin_port = htons(1234), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    wioSetPeerAddr(io, (struct sockaddr *) &peer, sizeof(peer));
    wioDetach(io);
    socket_accept_result_t *result = memoryAllocateZero(sizeof(*result));
    result->io                     = io;
    result->tunnel                 = adapter;
    result->wid                    = 0;
    result->real_localport         = 1234;
    wevent_t event                 = {.loop = env.loop};
    weventSetUserData(&event, result);
    expected_line = NULL;
    twf_adapter_yield_t test = {0};
    if (entry == kAdapterAfterYield)
        twfAdapterYieldStart(&test, kTunnelDispatchQuantum);
    observed_read_io     = io;
    observed_read_starts = 0;
    if (entry == kAdapterDirect)
        wloopInvokeNormalCallback(env.loop, acceptSocket, &event);
    else
    {
        event.cb = tcplistenerOnInboundConnected;
        twfRequire(wloopPostEvent(env.loop, &event) && wloopProcessEvents(env.loop, 0) >= 0, "dispatch accept");
    }
    twfRequire(expected_line != NULL, "accepted line did not receive Init");
    if (entry == kAdapterAfterYield)
    {
        twfRequire(observed_read_starts == 0 && ((mode == kAcceptedPause || mode == kAcceptedStop)
                                                     ? tunnelRetryPending(adapter, expected_line, true)
                                                     : lineRunnableEventCount(expected_line) != 0),
                   "listener ignored an Init hold across a worker yield");
        twfAdapterYieldFinish(&test);
        if (mode == kAcceptedStop)
        {
            twfRequire(tunnelConsumerPaused(adapter, expected_line, true) && ! (io->events & WW_READ) &&
                           wloopRequestQuiesce(env.loop),
                       "listener ignored the initial hold before Stop");
            tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleOwnedChildStop());
            wloopBeginQuiesce(env.loop);
            drainAcceptedLines(&env);
        }
        else
            discard wloopProcessEvents(env.loop, 0);
    }
    twfRequire(strstr(accepted_log, ipv6 ? "[2001:db8:1122:3344:5566:7788:99aa:bbcc]:1234" : "127.0.0.1:1234") != NULL,
               "accepted debug log truncated the local address or lost the logical port");
    if (mode == kAcceptedPause)
    {
        twfRequire(memoryCompare(wioGetLocaladdrU(io), &local, sockaddrLen(&local)) == 0,
                   "accepted debug logging changed the socket's local address");
        twfRequire(tunnelConsumerPaused(adapter, expected_line, true) && ! (io->events & WW_READ) &&
                       observed_read_starts == 0 && tunnelRetryPending(adapter, expected_line, true),
                   "startup armed reads while held or missed its retry");
        twfRequire(! wioIsSpliceEnabled(io), "Init preference was not applied before starting reads");
        tunnelReleaseUpstreamInput(neighbor, expected_line);
        tunnelReleaseUpstreamInput(neighbor, expected_line);
        twfRequire(lineCanStartWork(expected_line, adapter) && ! tunnelConsumerPaused(adapter, expected_line, true) &&
                       (io->events & WW_READ) && observed_read_starts == 1,
                   "release did not start reads exactly once");
        finishLine(expected_line);
    }
    else
        twfRequire(observed_read_starts == 0 && accepted_finishes == (mode == kAcceptedStop),
                   "startup read or Finish escaped cancellation");
    if (mode == kAcceptedSocketLoss)
        twfRequire(adapter_close == NULL && ! wioExists(env.loop, sockets[0]),
                   "startup reply missed the failed socket");
    observed_read_io = NULL;
    observed_write_fd = -1;
    twfRequire(! lineIsAlive(expected_line) &&
                   (mode == kAcceptedStop ? tables[0] == NULL : localidletableGetItemCount(tables[0]) == 0),
               "listener retained the line or a deadline after Finish");
    twfReleaseObservedLine(expected_line);
    expected_line = NULL;
    if (tables[0] != NULL)
        localidletableDestroy(tables[0]);
    close(sockets[1]);
    twfChainDestroy(chain);
    tunnelDestroy(adapter);
    tunnelDestroy(neighbor);
    twfWorkerEnvTeardown(&env);
    networkloggerDestroy();
}
#endif

#if WW_HAVE_SPLICE
static unsigned preference_reads;

static void preferSourceReads(line_t *line)
{
#ifdef TCP_PAUSE_TEST_LISTENER
    linePreferOrdinaryReadUpstream(line);
#else
    linePreferOrdinaryReadDownstream(line);
#endif
}

static input_result_t preferencePayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == neighbor && line == progress_fixture->line, "preference read reached the wrong line");
    twfRequire(sbufIsSplice(buf) == (preference_reads < 2), "receive boundary changed the wrong representation");
    sbuf_t *ordinary = buf;
    if (sbufIsSplice(buf))
        ordinary = sbufSpliceMaterializeToBuffer(
            buf, bufferpoolGetLargeBuffer(lineGetBufferPool(line)), lineGetBufferPool(line));
    twfRequire(sbufGetLength(ordinary) == 3 && memoryEqual(sbufGetRawPtr(ordinary), "abc", 3),
               "read preference changed payload bytes");
    lineReuseBuffer(line, ordinary);
    ++preference_reads;
    // No write follows this request: the next receive must observe it itself.
    preferSourceReads(line);
    preferSourceReads(line);
    return kInputReady;
}

static void runReadPreferenceCase(void)
{
    twfSetCase("directional ordinary-read preference without socket writes");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    twfRequire(! linePrefersOrdinaryReadUpstream(fixture.line) && ! linePrefersOrdinaryReadDownstream(fixture.line),
               "new line inherited a read preference");
    twfRequire(wioEnableSplice(fixture.io) == 0, "could not enable splice after adapter read registration");
#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnPayloadU = preferencePayload;
    linePreferOrdinaryReadDownstream(fixture.line);
    twfRequire(wioRead(fixture.io) == 0, "could not start listener preference reads");
#else
    neighbor->fnPayloadD = preferencePayload;
    neighbor->fnEstD     = connectorEst;
    linePreferOrdinaryReadUpstream(fixture.line);
    wioSetCallBackConnect(fixture.io, tcpconnectorOnOutBoundConnected);
    wioConnectCallBack(fixture.io);
#endif
    sbuf_t *empty = bufferpoolGetSmallBuffer(fixture.env.pool);
    submit(fixture.line, empty);
    twfRequire(wioIsSpliceEnabled(fixture.io), "opposite-direction preference changed this socket");
    preference_reads = 0;
    for (unsigned i = 0; i < 3; ++i)
    {
        twfRequire(write(fixture.peer, "abc", 3) == 3, "failed to feed adapter preference test");
        for (unsigned attempt = 0; attempt < 32 && preference_reads == i; ++attempt)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(preference_reads == i + 1, "adapter did not deliver preference input");
        twfRequire(wioIsSpliceEnabled(fixture.io) == (i == 0), "receive did not apply ordinary-read preference");
    }
    // Read retry observes a request made while reads are stopped, before another read.
    pauseAdapter(fixture.line);
    twfRequire(write(fixture.peer, "abc", 3) == 3, "failed to supply optimistic read");
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(preference_reads == 4 && ! (wioGetEvents(fixture.io) & WW_READ) &&
                   tunnelRetryPending(adapter, fixture.line, ! kWriteUpstream),
               "optimistic read did not park");
    twfRequire(wioEnableSplice(fixture.io) == 0, "could not switch stopped WIO mode");
    resumeAdapter(fixture.line);
    twfRequire(! wioIsSpliceEnabled(fixture.io), "retry did not reapply the persistent preference");
    progressTeardown(&fixture);
}
#endif

#include "tcp_ordered_eof.h"

static void runDispatchCases(void)
{
    runCapacityCase();
    runWriteCompletionCase(false);
    runWriteCompletionCase(true);
    runActiveWriteChargeCase(false);
    runActiveWriteChargeCase(true);
    runSmallPartialWriteCase(false);
    runSmallPartialWriteCase(true);
    runCompletionBeforeReply(false);
    runCompletionBeforeReply(true);
    runClosingRead(false);
    runClosingRead(true);
    runOptimisticRead(false);
    runOptimisticRead(true);
    runPacedRead(kReadGateFirst);
    runPacedRead(kReadResumeFirst);
    runPacedRead(kReadSocketLost);
    runQueuedWriteFailureCase(false);
    runDirectWriteFailureReentryCase(false);
    runDirectWriteFailureReentryCase(true);
    runTerminalSocketLoss(false);
    runTerminalSocketLoss(true);
    runIdleEnd(false);
    runIdleEnd(true);
    runQuiescedWrite();
    runInitialReadFailure();
    runReadRegistrationFailure(false);
#ifndef TCP_PAUSE_TEST_LISTENER
    runPacedRead(kReadTransparentGate);
    runQueuedWriteFailureCase(true);
    for (twf_adapter_entry_t entry = kAdapterDirect; entry <= kAdapterAfterYield; ++entry)
    {
        runEstReplyCase(false, entry);
        runEstReplyCase(true, entry);
    }
    for (pending_connect_t mode = kPendingUnused; mode <= kPendingAmbiguousError; ++mode)
        runCloseLingerPendingConnectCase(mode);
    for (pending_connect_t mode = kPendingDialError; mode <= kPendingAmbiguousError; ++mode)
        runOpenFailureCase(mode);
    runConnectingSmallPartialCase();
    runConnectingThresholdCase(false);
    runConnectingThresholdCase(true);
    runLateInitCase();
    runResolverPreEstCase(false);
    runResolverPreEstCase(true);
#endif
#ifdef TCP_PAUSE_TEST_LISTENER
    runLateEOFWatch(false);
    runLateEOFWatch(true);
    runReadRegistrationFailure(true);
    runAcceptedAdmissionCase();
    runAcceptedInitPauseCase(false, kAdapterDirect, kAcceptedPause);
    runAcceptedInitPauseCase(false, kAdapterAfterYield, kAcceptedStop);
    for (twf_adapter_entry_t entry = kAdapterWake; entry <= kAdapterAfterYield; ++entry)
    {
        runAcceptedInitPauseCase(entry == kAdapterAfterYield, entry, kAcceptedPause);
        runAcceptedInitPauseCase(false, entry, kAcceptedReject);
        runAcceptedInitPauseCase(false, entry, kAcceptedSocketLoss);
    }
#ifdef TCP_PAUSE_TEST_MUX
    for (mux_startup_t mode = kLowThreshold; mode <= kEarlyRelease; ++mode)
        runAcceptedMuxPauseCase(mode);
#endif
#endif
    runCloseLingerCase(false, false);
    runCloseLingerCase(true, false);
    runCloseLingerCase(true, true);
    runCloseLingerUncappedCase(false, false);
    runCloseLingerUncappedCase(true, true);
    runCloseLingerUncappedCase(false, true);
#ifndef TCP_PAUSE_TEST_LISTENER
    runCloseDiscardBudgetCase(false);
    runCloseDiscardBudgetCase(true);
    runCloseDiscardFlushCase(kDiscardFlushComplete);
    runCloseDiscardFlushCase(kDiscardFlushTimeout);
    runCloseDiscardFlushCase(kDiscardFlushStop);
    runCloseDiscardFlushCase(kDiscardAcrossWriteShutdown);
#endif
    runCloseLingerDeadlineCase(kLingerIdleExpiry);
    runCloseLingerDeadlineCase(kLingerAbsoluteTimerExpiry);
    runCloseLingerDeadlineCase(kLingerAbsoluteReadExpiry);
    runCloseLingerAdmissionCase();
    runCloseLingerUnhealthyCase(true);
    runCloseLingerUnhealthyCase(false);
    runOrdinaryCloseCase(false);
    runOrdinaryCloseCase(true);
#if WW_HAVE_SPLICE
    runReadPreferenceCase();
    runPauseCase(true, true);
    runPauseCase(true, false);
#endif
    runPauseCase(false, true);
    runPauseCase(false, false);
}

int main(int argc, char **argv)
{
    if (argc == 2 && stringCompare(argv[1], "--loopback") == 0)
    {
        runOrderedEOF(kOrderedPeerFinish, true);
        runOrderedEOF(kOrderedLocalClose, true);
#ifndef TCP_PAUSE_TEST_LISTENER
        runConnectorGreetingCase(kGreetingOrdinary);
        runConnectorGreetingCase(kGreetingYieldedResume);
        runConnectorGreetingCase(kGreetingEarlyResume);
        runConnectorGreetingCase(kGreetingHeldPause);
#endif
#ifdef TCP_PAUSE_TEST_DIRECT
        runDirectionalPair(kDirectReplay);
        runDirectionalPair(kDirectEOFDuringReplay);
        runDirectionalPair(kDirectResetDuringReplay);
        runDirectionalPair(kDirectEOFDuringDNS);
        runDirectionalPair(kDirectBothEOF);
        runDirectionalPair(kDirectSingleWrite);
        runDirectionalPair(kDirectSingleWriteYield);
        runDirectionalPair(kDirectPausedSocket);
#endif
        runPausedLoopbackClose(false, true, false);
        runPausedLoopbackClose(false, false, false);
        runPausedLoopbackClose(true, true, false);
        runPausedLoopbackClose(false, true, true);
        return 0;
    }
    if (argc == 2 && stringCompare(argv[1], "--ordered-eof") == 0)
    {
        controlled_pair = true;
        for (ordered_eof_mode_t mode = kOrderedPeerFinish; mode <= kOrderedStop; ++mode)
            runOrderedEOF(mode, false);
        runYieldedPressure(false, false);
        runYieldedPressure(true, false);
        runYieldedPressure(false, true);
        runYieldedPressure(true, true);
        runEmptyReceiveEOF(false);
#ifndef TCP_PAUSE_TEST_LISTENER
        runEmptyReceiveEOF(true);
#endif
        runWriteActivity();
        runWriteWakeDeadline();
        runBulkReplay(false);
        runBulkReplay(true);
#ifndef TCP_PAUSE_TEST_LISTENER
        runFailureAfterEst();
#endif
        runSplitResponse(false);
        runSplitResponse(true);
        runDispatchCases();
#ifdef TCP_PAUSE_TEST_DIRECT
        runDirectionalPair(kDirectRefuseInit);
        runDirectionalPair(kDirectFailDns);
        runDirectionalPair(kDirectStopResolving);
        runDirectionalPair(kDirectReplay);
        runDirectionalPair(kDirectEOFDuringReplay);
        runDirectionalPair(kDirectResetDuringReplay);
        for (direct_close_t mode = kDirectEOFDuringDNS; mode <= kDirectBothEOF; ++mode)
            runDirectionalPair(mode);
#endif
        return 0;
    }
    twfRequire(argc == 1, "expected no arguments, --ordered-eof or --loopback in a private network namespace");
#ifdef TCP_PAUSE_TEST_DIRECT
    runDirectionalPair(kDirectRefuseInit);
    runDirectionalPair(kDirectFailDns);
    runDirectionalPair(kDirectStopResolving);
#endif
    runDispatchCases();
    return 0;
}
