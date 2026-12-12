/*
 * Covers: tcp adapter pause close; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: runCapacityCase, runWriteCompletionCase, runActiveWriteChargeCase, runQueuedWriteFailureCase,
 * runCloseDiscardBudgetCase, runCloseDiscardFlushCase, runCloseLingerUncappedCase, runLateInitCase,
 * runResolverPreEstCase, runAcceptedInitPauseCase, runReadPreferenceCase; remaining
 * scenario calls are explicit in main
 * Checks: Assertion labels include: unexpected extra adapter drain send; connector destroyed its borrowed
 * line; Pause used the wrong neighbor or line; Pause preceded incoming FIFO admission
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.tcpconnector_pause_close_unit; waterwall.tcplistener_pause_close_unit
 * Organization: One source is compiled separately for TcpListener and TcpConnector. The shared
 * socketpair/send oracle compares the two ownership roles with the same Pause, write-completion and
 * charge cases.
 */
#ifdef TCP_PAUSE_TEST_LISTENER
#include "TcpListener/structure.h"
typedef tcplistener_lstate_t adapter_lstate_t;
typedef tcplistener_tstate_t adapter_tstate_t;
#else
#include "TcpConnector/structure.h"
typedef tcpconnector_lstate_t adapter_lstate_t;
typedef tcpconnector_tstate_t adapter_tstate_t;
#endif

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "loggers/network_logger.h"
#include "splice_buffer.h"
#include "wloop_internal.h"

#include <fcntl.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static tunnel_t *adapter, *neighbor;
static line_t   *expected_line;
static bool      close_on_pause;
static uint32_t  pause_calls;
static bool      nested_payload;

typedef enum idle_timer_stop_e
{
    kIdleTimerStopNone,
    kIdleTimerStopBeforeAdd,
    kIdleTimerStopAfterAdd,
} idle_timer_stop_e;

static idle_timer_stop_e idle_timer_stop;

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat)
{
    const idle_timer_stop_e stage = idle_timer_stop;
    idle_timer_stop               = kIdleTimerStopNone;
    if (stage == kIdleTimerStopBeforeAdd)
    {
        twfRequire(! wloopIsQuiescing(loop), "timer refusal fixture already quiesced");
        wloopBeginQuiesce(loop);
    }
    wtimer_t *timer = __real_wtimerAdd(loop, cb, timeout, repeat);
    if (stage == kIdleTimerStopBeforeAdd)
        twfRequire(timer == NULL, "quiescing owner admitted a timer");
    if (stage == kIdleTimerStopAfterAdd)
    {
        twfRequire(timer != NULL, "failed to create timer before exclusive quiescence");
        wloopBeginQuiesce(loop);
    }
    return timer;
}

static int      observed_write_fd = -1;
static int      observed_send_flags[3];
static unsigned observed_send_count;
static int      short_write_fd = -1;
ssize_t         __real_send(int fd, const void *buf, size_t len, int flags);
ssize_t         __wrap_send(int fd, const void *buf, size_t len, int flags);

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    if (fd == short_write_fd)
    {
        twfRequire(len > 1, "short-write fixture needs more than one byte");
        short_write_fd = -1;
        return __real_send(fd, buf, 1, flags);
    }
    if (fd == observed_write_fd)
    {
        twfRequire(observed_send_count < 3, "unexpected extra adapter drain send");
        observed_send_flags[observed_send_count++] = flags;
    }
    return __real_send(fd, buf, len, flags);
}

static void submit(line_t *line, sbuf_t *buf)
{
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelDownStreamPayload(adapter, line, buf);
#else
    tcpconnectorTunnelUpStreamPayload(adapter, line, buf);
#endif
}

static void finishLine(line_t *line)
{
#ifdef TCP_PAUSE_TEST_LISTENER
    // TcpListener owns this normal line and must destroy it on downstream Finish.
    tcplistenerTunnelDownStreamFinish(adapter, line);
#else
    // TcpConnector borrows this normal line; the fake previous neighbor is its owner.
    tcpconnectorTunnelUpStreamFinish(adapter, line);
    twfRequire(lineIsAlive(line), "connector destroyed its borrowed line");
    lineDestroy(line);
#endif
}

static void onPause(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && line == expected_line, "Pause used the wrong neighbor or line");
    ++pause_calls;
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(bufferqueueGetEntryCount(&ls->write_queue.queue) == 2, "Pause preceded incoming FIFO admission");
    twfRequire(ls->write_queue.pause_sent, "Pause latch was not published before callback");
    if (nested_payload)
    {
        nested_payload = false;
        sbuf_t *buf    = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufWrite(buf, "nested", 6);
        sbufSetLength(buf, 6);
        submit(line, buf);
    }
    if (close_on_pause)
    {
        finishLine(line);
    }
}

static void unexpectedExpiry(local_idle_item_t *item)
{
    discard item;
    twfRequire(false, "pause fixture unexpectedly expired");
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
    twfSetCase(
        close_line
            ? (splice_input ? "Pause closes line with splice input" : "Pause closes line with ordinary input")
            : (splice_input ? "Pause preserves line with splice input" : "Pause preserves line with ordinary input"));
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 64);
    adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor = tunnelCreate(NULL, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create pause fixture tunnels");
#ifdef TCP_PAUSE_TEST_LISTENER
    tunnelBind(adapter, neighbor);
    neighbor->fnPauseU = onPause;
#else
    tunnelBind(neighbor, adapter);
    neighbor->fnPauseD = onPause;
#endif
    twf_line_pool_t line_pool;
    twfLinePoolSetup(&line_pool, adapter->lstate_size, 1);
    line_t *line = twfLinePoolCreateLine(&line_pool);
    // Observe logical death and zeroed state without relying on freed storage.
    lineRef(line);
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "failed to create adapter socket pair");
    wio_t *io = wioGet(env.loop, sockets[0]);
    twfRequire(io != NULL && ! wioIsClosed(io), "failed to adopt adapter socket");
    adapter_lstate_t *ls = lineGetState(line, adapter);
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerLinestateInitialize(ls, io, adapter, line);
#else
    tcpconnectorLinestateInitialize(ls);
    ls->tunnel      = adapter;
    ls->line        = line;
    ls->io          = io;
#endif
    adapter_tstate_t   *ts    = tunnelGetState(adapter);
    local_idle_table_t *table = localIdleTableCreate(env.loop);
    twfRequire(table != NULL, "failed to create adapter idle table");
    local_idle_table_t *tables[1] = {table};
    ts->idle_tables               = tables;
    ls->idle_handle               = localidletableCreateItem(table, wioGetID(io), ls, unexpectedExpiry, 60000);
    twfRequire(ls->idle_handle != NULL, "failed to register adapter idle item");
    ls->write_queue.blocked = true;
    weventSetUserData(io, ls);

#if WW_HAVE_SPLICE
    twfRequire(wioEnableSplice(io) == 0, "failed to enable reads before queued preference check");
#ifdef TCP_PAUSE_TEST_LISTENER
    linePreferOrdinaryReadUpstream(line);
#else
    linePreferOrdinaryReadDownstream(line);
#endif
#endif
    sbuf_t *queued = twfTrackAcquired(sbufCreate(kAwqPauseThreshold + 1));
    sbufSetLength(queued, kAwqPauseThreshold + 1);
    memorySet(sbufGetMutablePtr(queued), 'Q', sbufGetLength(queued));
    queued                         = bufferqueuePushBack(&ls->write_queue.queue, queued);
    sbuf_t        *input           = makeInput(env.pool, splice_input);
    const uint32_t recycled_before = twfRecycleCount();
    close_on_pause                 = close_line;
    nested_payload                 = ! close_line;
    expected_line                  = line;
    pause_calls                    = 0;
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelDownStreamPayload(adapter, line, input);
#else
    tcpconnectorTunnelUpStreamPayload(adapter, line, input);
#endif
    expected_line = NULL;
    twfRequireEqualU32(pause_calls, 1, "adapter did not emit exactly one Pause");
    if (close_line)
    {
        twfRequire(! lineIsAlive(line) && wioIsClosed(io), "reentrant Finish did not close the line and socket");
        twfRequireLineStateZeroed(line, adapter, "paused write reused destroyed line state");
        twfRequireEqualU32(
            twfRecycleCount(), recycled_before + 2, "queued and still-local buffers were not settled once");

        if (splice_input)
        {
            sbuf_t *reused = bufferpoolGetSpliceBuffer(env.pool);
            twfRequire(reused == input && sbufSpliceIsReusable(reused), "unconsumed private body was not discarded");
            bufferpoolReuseBuffer(env.pool, reused);
        }
    }
    else
    {
        twfRequire(! wioIsSpliceEnabled(io), "queued payload did not apply read preference");
        twfRequire(lineIsAlive(line) && twfLineRefCount(line) == 2, "surviving Pause leaked a line reference");
        twfRequire(bufferqueueGetEntryCount(&ls->write_queue.queue) == 3 &&
                       bufferqueueGetLength(&ls->write_queue.queue) == kAwqPauseThreshold + 18,
                   "surviving Pause lost queue entries or bytes");
        sbuf_t *first = bufferqueuePopFront(&ls->write_queue.queue);
        twfRequire(sbufGetLength(first) == kAwqPauseThreshold + 1 && memoryEqual(sbufGetRawPtr(first), "Q", 1),
                   "surviving Pause changed FIFO order");
        bufferpoolReuseBuffer(env.pool, first);
        sbuf_t *received = bufferqueuePopFront(&ls->write_queue.queue);
        if (splice_input)
        {
            twfRequire(received == input, "surviving Pause replaced a splice wrapper");
            received = sbufSpliceMaterializeToBuffer(received, bufferpoolGetLargeBuffer(env.pool), env.pool);
        }
        twfRequire(sbufGetLength(received) == 11 && memoryEqual(sbufGetRawPtr(received), "HDR:payload", 11),
                   "surviving Pause corrupted its input payload");
        bufferpoolReuseBuffer(env.pool, received);
        sbuf_t *nested = bufferqueuePopFront(&ls->write_queue.queue);
        twfRequire(sbufGetLength(nested) == 6 && memoryEqual(sbufGetRawPtr(nested), "nested", 6),
                   "nested payload overtook older input");
        bufferpoolReuseBuffer(env.pool, nested);
        finishLine(line);
        twfRequireLineStateZeroed(line, adapter, "normal cleanup left adapter state alive");
    }
    twfRequireEqualU32(twfLineRefCount(line), 1, "closed line retained unexpected references");
    lineUnref(line);
    twfRequire(masterpoolGetCheckedOut(line_pool.master) == 0, "line was not returned to its pool");
    twfRequireNoLeakedBuffers();
    localidletableDestroy(table);
    close(sockets[1]);
    twfLinePoolTeardown(&line_pool);
    tunnelDestroy(adapter);
    tunnelDestroy(neighbor);
    twfWorkerEnvTeardown(&env);
}

static void onOverflow(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "overflow notified wrong neighbor");
#ifndef TCP_PAUSE_TEST_LISTENER
    lineDestroy(line);
#else
    discard line;
#endif
}

static void onCapacityPause(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && lineIsAlive(line), "invalid capacity Pause");
    ++pause_calls;
}

static void runCapacityCase(void)
{
    twfSetCase("TCP empty queued buffers hit finite capacity budget");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 64);
    adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor = tunnelCreate(NULL, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create pause fixture tunnels");
#ifdef TCP_PAUSE_TEST_LISTENER
    tunnelBind(adapter, neighbor);
    neighbor->fnPauseU = onPause;
#else
    tunnelBind(neighbor, adapter);
    neighbor->fnPauseD = onPause;
#endif
    twf_line_pool_t line_pool;
    twfLinePoolSetup(&line_pool, adapter->lstate_size, 1);
    line_t *line = twfLinePoolCreateLine(&line_pool);
    // Observe logical death and zeroed state without relying on freed storage.
    lineRef(line);
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "failed to create adapter socket pair");
    wio_t *io = wioGet(env.loop, sockets[0]);
    twfRequire(io != NULL && ! wioIsClosed(io), "failed to adopt adapter socket");
    adapter_lstate_t *ls = lineGetState(line, adapter);
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerLinestateInitialize(ls, io, adapter, line);
#else
    tcpconnectorLinestateInitialize(ls);
    ls->tunnel      = adapter;
    ls->line        = line;
    ls->io          = io;
#endif
    adapter_tstate_t   *ts    = tunnelGetState(adapter);
    local_idle_table_t *table = localIdleTableCreate(env.loop);
    twfRequire(table != NULL, "failed to create adapter idle table");
    local_idle_table_t *tables[1] = {table};
    ts->idle_tables               = tables;
    ls->idle_handle               = localidletableCreateItem(table, wioGetID(io), ls, unexpectedExpiry, 60000);
    twfRequire(ls->idle_handle != NULL, "failed to register adapter idle item");
    ls->write_queue.blocked = true;
    weventSetUserData(io, ls);

#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnFinU   = onOverflow;
    neighbor->fnPauseU = onCapacityPause;
#else
    neighbor->fnFinD   = onOverflow;
    neighbor->fnPauseD = onCapacityPause;
#endif
    pause_calls              = 0;
    size_t   accepted_charge = 0;
    unsigned entries         = 0;
    while (lineIsAlive(line))
    {
        // Large capacity, zero logical length: byte-only admission never refuses this.
        sbuf_t      *buf    = sbufCreate(1024 * 1024);
        const size_t charge = sbufGetQueueCharge(buf);
        const bool   fits   = accepted_charge <= kAwqMaxRetained - charge;
        submit(line, buf);
        ++entries;
        if (fits)
        {
            accepted_charge += charge;
            twfRequire(lineIsAlive(line), "capacity refused before hard ceiling");
            twfRequire(bufferqueueGetCharge(&ls->write_queue.queue) == accepted_charge, "incremental charge mismatch");
            twfRequire(bufferqueueGetLength(&ls->write_queue.queue) == 0, "empty buffers acquired logical bytes");
        }
        else
            twfRequire(! lineIsAlive(line), "capacity overflow did not settle line");
        twfRequire(entries <= 16, "zero-byte queue is not bounded");
    }
    twfRequireEqualU32(pause_calls, 1, "capacity pressure did not latch Pause");
    twfRequireLineStateZeroed(line, adapter, "overflow left state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "closed line retained unexpected references");
    lineUnref(line);
    twfRequire(masterpoolGetCheckedOut(line_pool.master) == 0, "line was not returned to its pool");
    twfRequireNoLeakedBuffers();
    localidletableDestroy(table);
    close(sockets[1]);
    twfLinePoolTeardown(&line_pool);
    tunnelDestroy(adapter);
    tunnelDestroy(neighbor);
    twfWorkerEnvTeardown(&env);
}

static void onDrainResume(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "drain resumed wrong neighbor");
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(! ls->write_queue.blocked && ! ls->write_queue.pause_sent && ls->write_queue.active.cost.charge == 0 &&
                   bufferqueueGetCharge(&ls->write_queue.queue) == 0,
               "Resume preceded drain/accounting settlement");
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 1);
    sbufWrite(buf, "C", 1);
    submit(line, buf);
    finishLine(line);
}

static void runWriteCompletionCase(bool finish_queued)
{
    twfSetCase(finish_queued ? "TCP Finish flushes queued writes with bounded MORE hints"
                             : "TCP write completion preserves FIFO across nested Resume and Finish");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 64);
    adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor = tunnelCreate(NULL, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create pause fixture tunnels");
#ifdef TCP_PAUSE_TEST_LISTENER
    tunnelBind(adapter, neighbor);
    neighbor->fnPauseU = onPause;
#else
    tunnelBind(neighbor, adapter);
    neighbor->fnPauseD = onPause;
#endif
    twf_line_pool_t line_pool;
    twfLinePoolSetup(&line_pool, adapter->lstate_size, 1);
    line_t *line = twfLinePoolCreateLine(&line_pool);
    // Observe logical death and zeroed state without relying on freed storage.
    lineRef(line);
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "failed to create adapter socket pair");
    wio_t *io = wioGet(env.loop, sockets[0]);
    twfRequire(io != NULL && ! wioIsClosed(io), "failed to adopt adapter socket");
    adapter_lstate_t *ls = lineGetState(line, adapter);
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerLinestateInitialize(ls, io, adapter, line);
#else
    tcpconnectorLinestateInitialize(ls);
    ls->tunnel      = adapter;
    ls->line        = line;
    ls->io          = io;
#endif
    adapter_tstate_t   *ts    = tunnelGetState(adapter);
    local_idle_table_t *table = localIdleTableCreate(env.loop);
    twfRequire(table != NULL, "failed to create adapter idle table");
    local_idle_table_t *tables[1] = {table};
    ts->idle_tables               = tables;
    ls->idle_handle               = localidletableCreateItem(table, wioGetID(io), ls, unexpectedExpiry, 60000);
    twfRequire(ls->idle_handle != NULL, "failed to register adapter idle item");
    ls->write_queue.blocked = true;
    weventSetUserData(io, ls);

#ifdef TCP_PAUSE_TEST_LISTENER
    neighbor->fnPauseU  = onCapacityPause;
    neighbor->fnResumeU = onDrainResume;
#else
    neighbor->fnPauseD  = onCapacityPause;
    neighbor->fnResumeD = onDrainResume;
#endif
    for (unsigned i = 0; i < 2; ++i)
    {
        // Preserve the pending Resume by crossing the independent retained-capacity watermark.
        sbuf_t *buf =
            i == 0 ? twfTrackAcquired(sbufCreate(kAwqPauseChargeThreshold)) : bufferpoolGetLargeBuffer(env.pool);
        sbufSetLength(buf, 1);
        sbufWrite(buf, i == 0 ? "A" : "B", 1);
        submit(line, buf);
    }
    sbuf_t *empty = bufferpoolGetSmallBuffer(env.pool);
    sbufSetLength(empty, 0);
    submit(line, empty);
    observed_write_fd   = sockets[0];
    observed_send_count = 0;
    if (finish_queued)
    {
        finishLine(line);
    }
    else
    {
#ifdef TCP_PAUSE_TEST_LISTENER
        tcplistenerOnWriteComplete(io);
#else
        tcpconnectorOnWriteComplete(io);
#endif
    }
    observed_write_fd = -1;
    twfRequire(observed_send_count == (finish_queued ? 2U : 3U), "adapter did not send each queued buffer");
    for (unsigned i = 0; i < observed_send_count; ++i)
    {
        twfRequire(((observed_send_flags[i] & MSG_MORE) != 0) == (i == 0),
                   "adapter MORE hint included an empty entry or survived the drain");
        twfRequire((observed_send_flags[i] & MSG_NOSIGNAL) != 0, "adapter send lost SIGPIPE suppression");
    }
    twfRequire(! lineIsAlive(line), "nested Resume Finish left line alive");
    char wire[3];
    const size_t bytes = finish_queued ? 2 : 3;
    twfRequire(recv(sockets[1], wire, bytes, MSG_WAITALL) == (ssize_t) bytes && memoryEqual(wire, "ABC", bytes),
               "write completion reentry changed FIFO bytes");
    twfRequireLineStateZeroed(line, adapter, "nested drain close left state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "closed line retained unexpected references");
    lineUnref(line);
    twfRequire(masterpoolGetCheckedOut(line_pool.master) == 0, "line was not returned to its pool");
    twfRequireNoLeakedBuffers();
    localidletableDestroy(table);
    close(sockets[1]);
    twfLinePoolTeardown(&line_pool);
    tunnelDestroy(adapter);
    tunnelDestroy(neighbor);
    twfWorkerEnvTeardown(&env);
}

typedef struct tcp_progress_fixture_s
{
    twf_worker_env_t    env;
    tunnel_chain_t     *chain;
    local_idle_table_t *tables[1];
    line_t             *line;
    wio_t              *io;
    int                 peer;
    unsigned            resumes, finishes;
    unsigned            init_calls, est_calls;
    tunnel_t           *resolver;
    node_t              resolver_node;
} tcp_progress_fixture_t;
static tcp_progress_fixture_t *progress_fixture;

static void progressInit(tunnel_t *t, line_t *line)
{
    discard t;
    progress_fixture->line = line;
    ++progress_fixture->init_calls;
}
static void progressFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "write failure finished the wrong neighbor");
    ++progress_fixture->finishes;
    twfRequireLineStateZeroed(line, adapter, "terminal callback preceded adapter cleanup");
#ifndef TCP_PAUSE_TEST_LISTENER
    lineDestroy(line);
#endif
}
static void progressResume(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && lineIsAlive(line), "write progress resumed a dead/wrong line");
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(! ls->write_queue.blocked && ! ls->write_queue.pause_sent && ls->write_queue.active.cost.charge == 0 &&
                   bufferqueueGetCharge(&ls->write_queue.queue) == 0,
               "write progress resumed before all retained allocation charges were released");
    ++progress_fixture->resumes;
}
static void progressSetupWithSockets(tcp_progress_fixture_t *fixture, bool with_resolver, const int sockets[2])
{
    memoryZero(fixture, sizeof(*fixture));
    progress_fixture = fixture;
    twfWorkerEnvSetup(&fixture->env, 4096, 64);
    fixture->env.loop->status = WLOOP_STATUS_RUNNING;
    adapter                   = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor                  = tunnelCreate(NULL, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to construct write-progress tunnels");
    adapter_tstate_t *ts                = tunnelGetState(adapter);
    ts->idle_tables                     = fixture->tables;
    fixture->chain                      = tunnelchainCreate(1);
    fixture->chain->sum_line_state_size = adapter->lstate_size;
#ifndef TCP_PAUSE_TEST_LISTENER
    if (with_resolver)
    {
        fixture->resolver_node = nodeDomainResolverGet();
        fixture->resolver      = fixture->resolver_node.createHandle(&fixture->resolver_node);
        twfRequire(fixture->resolver != NULL, "failed to construct real resolver prefix");
        adapter->lstate_offset = fixture->resolver->lstate_size;
        fixture->chain->sum_line_state_size += fixture->resolver->lstate_size;
    }
#else
    discard with_resolver;
#endif
    tunnelchainFinalize(fixture->chain);
    adapter->chain = fixture->chain;
    fixture->peer  = sockets[1];
    fixture->io    = wioGet(fixture->env.loop, sockets[0]);
    twfRequire(fixture->io != NULL && ! wioIsClosed(fixture->io), "progress WIO adoption failed");
#ifdef TCP_PAUSE_TEST_LISTENER
    tunnelBind(adapter, neighbor);
    neighbor->fnInitU           = progressInit;
    neighbor->fnPauseU          = onCapacityPause;
    neighbor->fnResumeU         = progressResume;
    neighbor->fnFinU            = progressFinish;
    ts->initial_idle_timeout_ms = ts->active_idle_timeout_ms = 60000;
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
    tcplistenerOnInboundConnected(&event);
    twfRequire(fixture->line != NULL, "listener did not admit fixture line");
    // The test drives only writes; peer closure must be observed by the write path.
    wioReadStop(fixture->io);
#else
    tunnelBind(neighbor, adapter);
    if (fixture->resolver != NULL)
    {
        tunnelBind(neighbor, fixture->resolver);
        tunnelBind(fixture->resolver, adapter);
        neighbor->chain_index          = 0;
        fixture->resolver->chain_index = 1;
        adapter->chain_index           = 2;
        fixture->resolver->chain = fixture->chain;
        adapter->fnInitU         = progressInit;
        adapter->fnFinU          = tcpconnectorTunnelUpStreamFinish;
        adapter->fnPayloadU      = tcpconnectorTunnelUpStreamPayload;
        adapter->fnPauseU        = tcpconnectorTunnelUpStreamPause;
        adapter->fnResumeU       = tcpconnectorTunnelUpStreamResume;
    }
    neighbor->fnPauseD        = onCapacityPause;
    neighbor->fnResumeD       = progressResume;
    neighbor->fnFinD          = progressFinish;
    fixture->line             = lineCreate(tunnelchainGetLinePools(fixture->chain), 0);
    tcpconnector_lstate_t *ls = lineGetState(fixture->line, adapter);
    tcpconnectorLinestateInitialize(ls);
    // The socketpair is connected already; connecting cases restore their initial hold explicitly.
    ls->write_queue.blocked = false;
    ls->tunnel         = adapter;
    ls->line           = fixture->line;
    ls->io             = fixture->io;
    fixture->tables[0] = localIdleTableCreate(fixture->env.loop);
    ls->idle_handle = localidletableCreateItem(fixture->tables[0], wioGetID(fixture->io), ls, unexpectedExpiry, 60000);
    twfRequire(ls->idle_handle != NULL, "failed to register write-progress idle item");
    weventSetUserData(fixture->io, ls);
    wioSetCallBackClose(fixture->io, tcpconnectorOnClose);
#endif
    lineRef(fixture->line);
    pause_calls = 0;
}

static void progressSetup(tcp_progress_fixture_t *fixture, bool with_resolver)
{
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0, "progress socketpair failed");
    const int send_size = 4096;
    twfRequire(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_size, sizeof(send_size)) == 0,
               "failed to limit fixture socket send buffer");
    progressSetupWithSockets(fixture, with_resolver, sockets);
}
static void progressTeardown(tcp_progress_fixture_t *fixture)
{
    if (lineIsAlive(fixture->line))
    {
        if (fixture->resolver != NULL)
        {
            tunnelUpStreamFin(fixture->resolver, fixture->line);
            twfRequireLineStateZeroed(fixture->line, fixture->resolver, "resolver state survived source Finish");
            lineDestroy(fixture->line);
        }
        else
            finishLine(fixture->line);
    }
    twfRequireLineStateZeroed(fixture->line, adapter, "write-progress state survived close");
    twfRequire(twfLineRefCount(fixture->line) == 1, "write-progress line reference leaked");
    lineUnref(fixture->line);
    twfRequireNoLeakedBuffers();
    if (fixture->tables[0] != NULL)
        localidletableDestroy(fixture->tables[0]);
    if (fixture->peer >= 0)
        close(fixture->peer);
    tunnelchainDestroy(fixture->chain);
    tunnelDestroy(adapter);
    if (fixture->resolver != NULL)
    {
        fixture->resolver->onDestroy(fixture->resolver, wwLifecycleStartupRollback());
        memoryFree(fixture->resolver_node.type);
    }
    tunnelDestroy(neighbor);
    twfWorkerEnvTeardown(&fixture->env);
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

static void unexpectedLingerPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    discard line;
    discard buf;
    twfRequire(false, "detached adapter forwarded discarded input");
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
    /* Match runtime wake preparation while the TCP descriptor is still open.
     * A first dispatch after close could otherwise reuse its cached WIO slot
     * for the wake descriptor, invalidating this fixture's socket observation. */
    twfRequire(wloopPrepareWakeup(fixture.env.loop), "failed to prepare loopback close fixture wakeup");
    configureCloseFixture(&fixture, linger_enabled);
    if (peer_write_shutdown)
    {
        lineMarkFallback(fixture.line);
        lineMarkPeerWriteShutdown(fixture.line);
    }
    twfRequire(wioRead(fixture.io) == 0, "failed to start fixture socket reads");
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelDownStreamPause(adapter, fixture.line);
#else
    tcpconnectorTunnelUpStreamPause(adapter, fixture.line);
#endif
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
        twfRequire(wioIsClosed(fixture.io) && localidletableGetItemCount(fixture.tables[0]) == 0 &&
                       fixture.finishes == 0 && fixture.resumes == 0,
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
        twfRequire(! wioIsClosed(fixture.io) && localidletableGetItemCount(fixture.tables[0]) == 1,
                   "TCP Finish did not retain the socket for bounded cleanup");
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
        twfRequire(! wioIsClosed(fixture.io), "adapter released the socket before peer EOF");
        const uint32_t recycled = twfRecycleCount();
        twfRequire(send(fixture.peer, "late", 4, MSG_NOSIGNAL) == 4, "peer could not send after receiving EOF");
        for (unsigned attempt = 0; attempt < 200 && twfRecycleCount() == recycled; ++attempt)
            discard wloopProcessEvents(fixture.env.loop, 1);
        twfRequire(twfRecycleCount() > recycled, "detached adapter did not discard late input after EOF");
        twfRequire(shutdown(fixture.peer, SHUT_WR) == 0, "failed to close peer write side after EOF");
        for (unsigned attempt = 0; attempt < 200 && ! wioIsClosed(fixture.io); ++attempt)
            discard wloopProcessEvents(fixture.env.loop, 1);
    }
    twfRequire(wioIsClosed(fixture.io) && localidletableGetItemCount(fixture.tables[0]) == 0 && fixture.finishes == 0 &&
                   fixture.resumes == 0,
               "TCP EOF drain retained socket state or called the retired line");
    progressTeardown(&fixture);
}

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
        sbuf_t *body = twfTrackAcquired(sbufCreate((uint32_t) body_bytes));
        memorySet(sbufGetMutablePtr(body), 'A', body_bytes);
        sbufSetLength(body, (uint32_t) body_bytes);
        submit(fixture.line, body);
        twfRequire(! wioCheckWriteComplete(fixture.io), "linger fixture did not retain response bytes");
        sbuf_t *suffix = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufWrite(suffix, "BC", 2);
        sbufSetLength(suffix, 2);
        submit(fixture.line, suffix);
    }

    const uint64_t finish_ms = wloopNowMonotonicMS(fixture.env.loop);
    const hash_t   socket_id = (hash_t) wioGetID(fixture.io);
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && ! wioIsClosed(fixture.io),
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
        wloopCloseNormalAdmission(fixture.env.loop);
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
        twfRequire(recv(fixture.peer, &byte, 1, MSG_DONTWAIT) == 0,
                   "adapter did not send FIN after completing response output");
        const uint32_t recycled = twfRecycleCount();
        twfRequire(send(fixture.peer, "ignored", 7, 0) == 7, "half-closed adapter stopped accepting input");
        for (unsigned i = 0; i < 32 && twfRecycleCount() == recycled; ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(twfRecycleCount() > recycled && ! wioIsClosed(fixture.io),
                   "half-closed adapter did not discard input while remaining open");
        twfRequire(shutdown(fixture.peer, SHUT_WR) == 0, "failed to close linger peer sending direction");
        for (unsigned i = 0; i < 32 && ! wioIsClosed(fixture.io); ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(wioIsClosed(fixture.io) && weventGetUserdata(fixture.io) == NULL &&
                       localidletableGetItemCount(fixture.tables[0]) == 0,
                   "peer EOF retained detached socket context");
    }
    twfRequire(fixture.finishes == 0 && fixture.resumes == 0, "detached socket called a tunnel after Finish");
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
    twfRequire(fixture->finishes == 0 && fixture->resumes == 0, "discard cleanup called a tunnel after Finish");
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
    twfRequire(shutdown(fixture.peer, SHUT_WR) == 0, "failed to finish uncapped discard peer");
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
    sbuf_t      *body               = twfTrackAcquired(sbufCreate(body_bytes));
    memorySet(sbufGetMutablePtr(body), 'A', body_bytes);
    sbufSetLength(body, body_bytes);
    submit(fixture.line, body);
    sbuf_t *suffix = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufWrite(suffix, "BC", 2);
    sbufSetLength(suffix, 2);
    submit(fixture.line, suffix);
    twfRequire(! wioCheckWriteComplete(fixture.io), "discard-budget fixture requires queued output");

    const uint64_t start_ms      = UINT64_C(5000000000);
    fixture.env.loop->cur_hrtime = start_ms * 1000;
    const int    fd              = wioGetFD(fixture.io);
    const hash_t socket_id       = (hash_t) wioGetID(fixture.io);
    finishLine(fixture.line);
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
        wloopCloseNormalAdmission(fixture.env.loop);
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
        twfRequire(recv(fixture.peer, &byte, 1, MSG_DONTWAIT) == 0,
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
    const uint64_t start_ms      = UINT64_C(5000000000);
    fixture.env.loop->cur_hrtime = start_ms * 1000;
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line), "linger deadline fixture retained its normal line");

    const int      fd        = wioGetFD(fixture.io);
    const hash_t   key       = (hash_t) wioGetID(fixture.io);
    const wread_cb read_cb   = wioGetCallBackRead(fixture.io);
    const uint64_t offsets[] = {4000, 8000, 12000, 16000, 20000, 24000, 28000, 29999};
    for (size_t i = 0; ! idle_expiry && i < ARRAY_SIZE(offsets); ++i)
    {
        fixture.env.loop->cur_hrtime = (start_ms + offsets[i]) * 1000 + 999;
        sbuf_t *buf                  = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        read_cb(fixture.io, buf);
        local_idle_item_t *idle = localidletableGetIdleItemByHash(fixture.tables[0], key);
        twfRequire(! wioIsClosed(fixture.io) && idle != NULL &&
                       idle->expire_at_ms == start_ms + min(offsets[i] + 5000, UINT64_C(30000)),
                   "input did not refresh inactivity within the fixed 30-second cap");
    }
    const uint64_t deadline = start_ms + (idle_expiry ? 5000 : 30000);
    if (expiry == kLingerAbsoluteReadExpiry)
    {
        fixture.env.loop->cur_hrtime = deadline * 1000;
        sbuf_t *buf                  = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        read_cb(fixture.io, buf);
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
    twfRequire(fixture.finishes == 0 && fixture.resumes == 0, "socket deadline called a tunnel after Finish");
    wloopUpdateTime(fixture.env.loop);
    progressTeardown(&fixture);
}

static void runCloseLingerAdmissionCase(void)
{
    twfSetCase("quiescence refuses a new detached socket drain");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    configureCloseFixture(&fixture, true);
    wloopCloseNormalAdmission(fixture.env.loop);
    wloopBeginQuiesce(fixture.env.loop);
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleProcessShutdown());
    tcplistenerTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
#else
    tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleProcessShutdown());
#endif
    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && wioIsClosed(fixture.io) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "late Finish retained a line, socket or new idle entry during quiescence");
    twfRequire(fixture.finishes == 0 && fixture.resumes == 0,
               "quiescent Finish reflected a callback toward its sender");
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
    twfRequire(! lineIsAlive(fixture.line) && wioIsClosed(fixture.io) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "Finish retained an unhealthy socket or idle entry");
    twfRequire(fixture.finishes == 0 && fixture.resumes == 0,
               "Finish on an unhealthy socket reflected a callback toward its sender");
    progressTeardown(&fixture);
}

#ifndef TCP_PAUSE_TEST_LISTENER
static void runCloseLingerPendingConnectCase(void)
{
    twfSetCase("Finish during pending outbound connect refuses a detached socket drain");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_tstate_t *state       = tunnelGetState(adapter);
    state->linger_on_normal_close = true;
    adapter_lstate_t *ls          = lineGetState(fixture.line, adapter);
    ls->write_queue.blocked       = true;
    fixture.io->connect           = 1;
    twfRequire(! wioIsConnected(fixture.io), "fixture socket unexpectedly published WIO connect completion");

    finishLine(fixture.line);
    twfRequire(! lineIsAlive(fixture.line) && wioIsClosed(fixture.io) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "Finish retained a pending connection or registered it for linger");
    twfRequire(fixture.finishes == 0 && fixture.resumes == 0,
               "Finish during pending connect reflected a callback toward its sender");
    progressTeardown(&fixture);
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
    twfRequire(! lineIsAlive(fixture.line) && wioIsClosed(fixture.io) &&
                   localidletableGetItemCount(fixture.tables[0]) == 0,
               "ordinary close retained a socket or idle entry");
    progressTeardown(&fixture);
}

static void runActiveWriteChargeCase(bool overflow)
{
    twfSetCase(overflow ? "partial active WIO allocation plus adapter queue obeys exact combined hard limit"
                        : "partial WIO progress retains allocation charge and drains queued suffix in FIFO order");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls         = lineGetState(fixture.line, adapter);
    const uint32_t    body_bytes = 256 * 1024;
    sbuf_t           *active     = twfTrackAcquired(sbufCreate(kAwqMaxRetained / 2));
    sbufSetLength(active, body_bytes);
    memorySet(sbufGetMutablePtr(active), 'A', body_bytes);
    const size_t active_charge = sbufGetQueueCharge(active);
    submit(fixture.line, active);
    size_t pending_bytes = wioGetWriteBufSize(fixture.io);
    twfRequire(pending_bytes > 0 && pending_bytes < body_bytes && ls->write_queue.blocked &&
                   ls->write_queue.active.cost.charge == active_charge &&
                   bufferqueueGetCharge(&ls->write_queue.queue) == 0 && pause_calls == 1,
               "real socket write did not retain the partial active allocation");
    twfRequire(ls->write_queue.active.budget == &ls->write_queue.budget &&
                   bufferbudgetGetUsage(&ls->write_queue.budget).bytes == pending_bytes &&
                   bufferbudgetGetUsage(&ls->write_queue.budget).charge == active_charge,
               "direct WIO return did not reconcile active logical bytes");
    const size_t suffix_capacity = kAwqMaxRetained - active_charge - sizeof(sbuf_t) - kSbufAllocationAlignment;
    sbuf_t      *suffix          = twfTrackAcquired(sbufCreate((uint32_t) suffix_capacity));
    sbufWrite(suffix, "BC", 2);
    sbufSetLength(suffix, 2);
    submit(fixture.line, suffix);
    twfRequire(lineIsAlive(fixture.line) &&
                   ls->write_queue.active.cost.charge + bufferqueueGetCharge(&ls->write_queue.queue) == kAwqMaxRetained,
               "exact combined active-plus-queue charge was refused or uncharged");
    size_t  received = progressReadPeer(&fixture, 0, body_bytes);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(wioGetWriteBufSize(fixture.io) < pending_bytes && wioGetWriteBufSize(fixture.io) > 0 &&
                   ls->write_queue.active.cost.charge == active_charge &&
                   ls->write_queue.active.cost.charge + bufferqueueGetCharge(&ls->write_queue.queue) == kAwqMaxRetained,
               "partial WIO progress released allocation charge before completion");
    twfRequire(ls->write_queue.active.cost.bytes == wioGetWriteBufSize(fixture.io) &&
                   bufferbudgetGetUsage(&ls->write_queue.budget).bytes == wioGetWriteBufSize(fixture.io) + 2 &&
                   bufferbudgetGetUsage(&ls->write_queue.budget).charge == kAwqMaxRetained,
               "partial callback did not release only consumed logical bytes");
    if (overflow)
    {
        submit(fixture.line, twfTrackAcquired(sbufCreate(0)));
        twfRequire(! lineIsAlive(fixture.line) && fixture.finishes == 1 && fixture.resumes == 0,
                   "one-over active-plus-queue charge did not terminate the exact line");
    }
    for (unsigned i = 0; i < 1024 && ! wioCheckWriteComplete(fixture.io); ++i)
    {
        received = progressReadPeer(&fixture, received, body_bytes);
        discard wloopProcessEvents(fixture.env.loop, 0);
    }
    received = progressReadPeer(&fixture, received, body_bytes);
    twfRequire(wioCheckWriteComplete(fixture.io) && received == body_bytes + (overflow ? 0 : 2),
               "bounded partial-write fixture did not complete all surviving bytes");
    twfRequire(fixture.resumes == (overflow ? 0U : 1U), "partial-write drain repeated or omitted Resume");
    if (! overflow)
        twfRequire(ls->write_queue.active.budget == NULL && bufferbudgetGetUsage(&ls->write_queue.budget).charge == 0 &&
                       bufferqueueGetCharge(&ls->write_queue.queue) == 0,
                   "completed write leaked capacity charge");
    progressTeardown(&fixture);
}

static void runSmallPartialWriteCase(void)
{
    twfSetCase("small direct partial TCP write pauses below the queued admission threshold");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls  = lineGetState(fixture.line, adapter);
    sbuf_t           *buf = twfTrackAcquired(sbufCreate(2));
    sbufWrite(buf, "AB", 2);
    sbufSetLength(buf, 2);
    const size_t charge = sbufGetQueueCharge(buf);
    twfRequire(charge < kAwqPauseThreshold, "small write exceeds the queued Pause threshold");
    short_write_fd = wioGetFD(fixture.io);
    submit(fixture.line, buf);
    twfRequire(short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 && pause_calls == 1 &&
                   ls->write_queue.blocked && ls->write_queue.pause_sent &&
                   ls->write_queue.active.cost.charge == charge,
               "small direct partial write did not publish retained ownership and Pause");
    for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    char wire[2];
    twfRequire(wioCheckWriteComplete(fixture.io) && fixture.resumes == 1 && pause_calls == 1 &&
                   recv(fixture.peer, wire, sizeof(wire), MSG_DONTWAIT) == sizeof(wire) &&
                   memoryEqual(wire, "AB", sizeof(wire)),
               "small partial write did not drain in order with one Resume");
    progressTeardown(&fixture);
}

static void runQueuedWriteFailureCase(void)
{
    twfSetCase("failed WIO write during adapter FIFO drain closes once without Resume or queued-suffix reuse");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls = lineGetState(fixture.line, adapter);
    ls->write_queue.blocked = true;
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *buf = bufferpoolGetLargeBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        sbufWrite(buf, i == 0 ? "A" : "B", 1);
        submit(fixture.line, buf);
    }
    close(fixture.peer);
    fixture.peer = -1;
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerOnWriteComplete(fixture.io);
#else
    tcpconnectorOnWriteComplete(fixture.io);
#endif
    twfRequire(fixture.resumes == 0, "failed FIFO write incorrectly resumed its producer");
    if (lineIsAlive(fixture.line))
        twfRequire(bufferqueueGetEntryCount(&ls->write_queue.queue) == 1, "failed write continued into queued suffix");
    for (unsigned i = 0; i < 8 && lineIsAlive(fixture.line); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(! lineIsAlive(fixture.line) && fixture.finishes == 1 && fixture.resumes == 0,
               "asynchronous write failure did not settle the owner once");
    progressTeardown(&fixture);
}

static void runDirectWriteFailureReentryCase(void)
{
    twfSetCase("failed direct TCP write retains bounded later input until asynchronous close");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls = lineGetState(fixture.line, adapter);
    close(fixture.peer);
    fixture.peer  = -1;
    sbuf_t *first = twfTrackAcquired(sbufCreate(1));
    sbufWrite(first, "A", 1);
    sbufSetLength(first, 1);
    const size_t active_charge = sbufGetQueueCharge(first);
    observed_write_fd          = wioGetFD(fixture.io);
    observed_send_count        = 0;
    submit(fixture.line, first);
    twfRequire(lineIsAlive(fixture.line) && ! wioIsClosed(fixture.io) && observed_send_count == 1 &&
                   ls->write_queue.active.cost.charge == active_charge &&
                   bufferqueueGetEntryCount(&ls->write_queue.queue) == 0,
               "failed direct write did not preserve its reservation until asynchronous close");

    // A caller can submit another admitted buffer before the queued close event runs.
    sbuf_t *second = twfTrackAcquired(sbufCreate(1));
    sbufWrite(second, "B", 1);
    sbufSetLength(second, 1);
    const size_t queued_charge = sbufGetQueueCharge(second);
    submit(fixture.line, second);
    twfRequire(lineIsAlive(fixture.line) && observed_send_count == 1 && ls->write_queue.blocked &&
                   ls->write_queue.active.cost.charge == active_charge &&
                   bufferqueueGetEntryCount(&ls->write_queue.queue) == 1 &&
                   bufferbudgetGetUsage(&ls->write_queue.budget).charge == active_charge + queued_charge &&
                   pause_calls == 0 && fixture.resumes == 0,
               "input following a failed direct write retried I/O or replaced the active reservation");
    for (unsigned i = 0; i < 8 && lineIsAlive(fixture.line); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(! lineIsAlive(fixture.line) && wioIsClosed(fixture.io) && fixture.finishes == 1 &&
                   fixture.resumes == 0 && observed_send_count == 1,
               "failed direct write did not close once and discard the retained suffix without Resume");
    observed_write_fd = -1;
    progressTeardown(&fixture);
}

#ifndef TCP_PAUSE_TEST_LISTENER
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
static void connectorEst(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && line == progress_fixture->line, "connector Est used the wrong association");
    ++progress_fixture->est_calls;
}

static void resolverResume(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && line == progress_fixture->line && lineIsAlive(line),
               "resolver resumed a dead/wrong line");
    ++progress_fixture->resumes;
}

static bool close_during_est;

static void connectorReentrantEst(tunnel_t *t, line_t *line)
{
    connectorEst(t, line);
    adapter_lstate_t *ls = lineGetState(line, adapter);
    twfRequire(! ls->write_queue.blocked && ls->write_queue.pause_sent && ls->write_queue.active.cost.charge == 0 &&
                   bufferqueueGetEntryCount(&ls->write_queue.queue) == 0 && progress_fixture->resumes == 0,
               "connect drain consumed its pending Resume before Est returned");
    if (close_during_est)
    {
        finishLine(line);
        return;
    }
    sbuf_t *buf = twfTrackAcquired(sbufCreate(2));
    sbufWrite(buf, "BC", 2);
    sbufSetLength(buf, 2);
    short_write_fd = wioGetFD(progress_fixture->io);
    submit(line, buf);
}

static void runEstReentryCase(bool close_line)
{
    twfSetCase(close_line ? "connector Est closes before a pending Resume"
                          : "connector Est writes a partial buffer before a pending Resume");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    ls->write_queue.blocked = true;
    neighbor->fnEstD        = connectorReentrantEst;
    close_during_est        = close_line;
    // Capacity pressure leaves socket space for the nested two-byte write during Est.
    const uint32_t body_bytes = 1;
    sbuf_t        *buf        = twfTrackAcquired(sbufCreate(kAwqPauseChargeThreshold));
    memorySet(sbufGetMutablePtr(buf), 'A', body_bytes);
    sbufSetLength(buf, body_bytes);
    submit(fixture.line, buf);
    twfRequire(pause_calls == 1 && ls->write_queue.pause_sent, "connecting input did not establish a pending Pause");
    tcpconnectorOnOutBoundConnected(fixture.io);
    twfRequire(fixture.est_calls == 1 && fixture.resumes == 0 && pause_calls == 1,
               "Est reentry emitted a stale Resume or repeated Pause");
    if (close_line)
    {
        twfRequire(! lineIsAlive(fixture.line), "Est Finish left its owned line alive");
    }
    else
    {
        twfRequire(lineIsAlive(fixture.line) && short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 &&
                       ls->write_queue.blocked && ls->write_queue.pause_sent,
                   "Est partial write lost the existing producer hold");
        for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(wioCheckWriteComplete(fixture.io) && fixture.resumes == 1 && pause_calls == 1,
                   "Est partial write did not release its producer once after draining");
    }
    twfRequire(progressReadPeer(&fixture, 0, body_bytes) == body_bytes + (close_line ? 0 : 2),
               "Est reentry changed the accepted FIFO bytes");
    progressTeardown(&fixture);
}

static void runConnectingSmallPartialCase(void)
{
    twfSetCase("small connecting FIFO partial drain does not invent Pause or Resume");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    ls->write_queue.blocked = true;
    neighbor->fnEstD        = connectorEst;
    sbuf_t *buf             = twfTrackAcquired(sbufCreate(128 * 1024));
    sbufWrite(buf, "AB", 2);
    sbufSetLength(buf, 2);
    twfRequire(sbufGetQueueCharge(buf) < kAwqPauseChargeThreshold,
               "ordinary read allocation exceeds the retained-capacity Pause threshold");
    submit(fixture.line, buf);
    twfRequire(pause_calls == 0 && ! ls->write_queue.pause_sent,
               "small connecting input unexpectedly paused its producer");
    short_write_fd = wioGetFD(fixture.io);
    tcpconnectorOnOutBoundConnected(fixture.io);
    twfRequire(short_write_fd == -1 && wioGetWriteBufSize(fixture.io) == 1 && fixture.est_calls == 1 &&
                   fixture.resumes == 0 && pause_calls == 0 && ls->write_queue.blocked && ! ls->write_queue.pause_sent,
               "partial connecting drain changed the below-threshold notification policy");
    for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    char wire[2];
    twfRequire(wioCheckWriteComplete(fixture.io) && fixture.resumes == 0 && pause_calls == 0 &&
                   ! ls->write_queue.blocked && recv(fixture.peer, wire, sizeof(wire), MSG_DONTWAIT) == sizeof(wire) &&
                   memoryEqual(wire, "AB", sizeof(wire)),
               "small connecting drain emitted pressure without an earlier Pause or changed FIFO bytes");
    progressTeardown(&fixture);
}

static void runConnectingThresholdCase(bool reach_threshold)
{
    twfSetCase(reach_threshold ? "connecting FIFO pauses at exactly 4096 payload bytes"
                               : "4095 connecting payload bytes drain without Pause or Resume");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, false);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    ls->write_queue.blocked = true;
    neighbor->fnEstD        = connectorEst;
    sbuf_t *first           = twfTrackAcquired(sbufCreate(64 * 1024));
    memorySet(sbufGetMutablePtr(first), 'A', 4095);
    sbufSetLength(first, 4095);
    submit(fixture.line, first);
    twfRequire(pause_calls == 0 && ! ls->write_queue.pause_sent && ls->write_queue.blocked &&
                   bufferqueueGetLength(&ls->write_queue.queue) == 4095,
               "4095 connecting payload bytes paused before the payload watermark");
    if (reach_threshold)
    {
        sbuf_t *last = twfTrackAcquired(sbufCreate(128 * 1024));
        sbufWrite(last, "A", 1);
        sbufSetLength(last, 1);
        submit(fixture.line, last);
        twfRequire(pause_calls == 1 && ls->write_queue.pause_sent &&
                       bufferqueueGetLength(&ls->write_queue.queue) == 4096,
                   "4096 connecting payload bytes did not latch exactly one Pause");
    }
    const size_t body_bytes = reach_threshold ? 4096 : 4095;
    tcpconnectorOnOutBoundConnected(fixture.io);
    size_t received = progressReadPeer(&fixture, 0, body_bytes);
    for (unsigned i = 0; i < 32 && ! wioCheckWriteComplete(fixture.io); ++i)
    {
        discard wloopProcessEvents(fixture.env.loop, 0);
        received = progressReadPeer(&fixture, received, body_bytes);
    }
    twfRequire(wioCheckWriteComplete(fixture.io) && received == body_bytes && fixture.est_calls == 1 &&
                   pause_calls == (reach_threshold ? 1U : 0U) && fixture.resumes == (reach_threshold ? 1U : 0U),
               "connecting FIFO changed bytes or emitted unmatched Pause/Resume on connection completion");
    twfRequire(! ls->write_queue.blocked && ! ls->write_queue.pause_sent &&
                   bufferbudgetGetUsage(&ls->write_queue.budget).charge == 0,
               "connecting FIFO completion left retained accounting or a producer hold");
    progressTeardown(&fixture);
}

static void runResolverPreEstCase(bool literal)
{
    twfSetCase(literal ? "literal resolver path admits real connector payload before transport Est"
                       : "DNS completion transfers older payload into real connector before transport Est");
    tcp_progress_fixture_t fixture;
    progressSetup(&fixture, true);
    adapter_lstate_t *ls    = lineGetState(fixture.line, adapter);
    ls->write_queue.blocked = true; // Mock only the pending socket connect; writes and completion use production paths.
    neighbor->fnEstD        = connectorEst;
    neighbor->fnResumeD     = resolverResume;
    address_context_t *dest = lineGetDestinationAddressContext(fixture.line);
    if (literal)
        addresscontextSetIpAddress(dest, "127.0.0.1");
    else
        addresscontextDomainSet(dest, "connector.invalid", 17);
    addresscontextSetPort(dest, 443);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    connector_dns_callback = NULL;
    tunnelUpStreamInit(fixture.resolver, fixture.line);
    sbuf_t *first = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufWrite(first, "A", 1);
    sbufSetLength(first, 1);
    tunnelUpStreamPayload(fixture.resolver, fixture.line, first);
    if (! literal)
    {
        twfRequire(fixture.init_calls == 0 && fixture.est_calls == 0 && connector_dns_callback != NULL &&
                       bufferqueueGetEntryCount(&ls->write_queue.queue) == 0,
                   "DNS-pending payload reached a connector before adjacent Init");
        dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
        struct sockaddr_in *addr   = (struct sockaddr_in *) &answer.addr;
        addr->sin_family           = AF_INET;
        addr->sin_addr.s_addr      = htonl(INADDR_LOOPBACK);
        connector_dns_callback(
            connector_dns_tunnel, connector_dns_line, connector_dns_userdata, ARES_SUCCESS, NULL, &answer, 1);
        lineUnref(connector_dns_line);
        connector_dns_callback = NULL;
    }
    twfRequire(fixture.init_calls == 1 && fixture.est_calls == 0 && ls->write_queue.blocked &&
                   bufferqueueGetEntryCount(&ls->write_queue.queue) == 1 &&
                   bufferqueueGetCharge(&ls->write_queue.queue) > 0 && ! ls->write_queue.pause_sent &&
                   pause_calls == (literal ? 0U : 1U) && fixture.resumes == (literal ? 0U : 1U),
               "initialized connector did not admit DNS/literal payload before Est");
    sbuf_t *second = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufWrite(second, "B", 1);
    sbufSetLength(second, 1);
    tunnelUpStreamPayload(fixture.resolver, fixture.line, second);
    twfRequire(bufferqueueGetEntryCount(&ls->write_queue.queue) == 2,
               "admitted connecting payload was lost before Est");
    tcpconnectorOnOutBoundConnected(fixture.io);
    char received[2];
    twfRequire(recv(fixture.peer, received, sizeof(received), 0) == sizeof(received) &&
                   memoryEqual(received, "AB", 2) && fixture.est_calls == 1 && fixture.resumes == (literal ? 0U : 1U) &&
                   pause_calls == (literal ? 0U : 1U),
               "connect completion lost FIFO, Est or pressure release through resolver");
    twfRequire(! ls->write_queue.blocked && bufferqueueGetCharge(&ls->write_queue.queue) == 0 &&
                   ls->write_queue.active.cost.charge == 0,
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
    const int fd = __real_socket(domain, type, protocol);
    if (capture_connect_socket && domain == AF_INET && type == SOCK_STREAM)
    {
        twfRequire(created_connect_fd == -1, "late Init created more than one connector socket");
        created_connect_fd = fd;
    }
    return fd;
}

static bool prepareLateInit(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *user_lstate)
{
    discard                                resolver;
    discard                                owner;
    discard                                line;
    tcpconnector_prepared_connection_t    *prepared = user_lstate;
    prepared->socket_options.fwmark                 = kFwMarkInvalid;
    return true;
}

static void lateInitFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor, "late Init finished the wrong neighbor");
    twfRequireLineStateZeroed(line, adapter, "late Init notified its owner before cleanup");
    ++late_init_finishes;
    lineDestroy(line);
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
            resolver, adapter, sizeof(tcpconnector_prepared_connection_t), prepareLateInit, NULL);
        tunnelBind(neighbor, resolver);
        tunnelBind(resolver, adapter);
        neighbor->chain_index         = 0;
        resolver->chain_index         = 1;
        adapter->chain_index          = 2;
        adapter->fnInitU              = tcpconnectorTunnelUpStreamInit;
        neighbor->fnFinD              = lateInitFinish;
        adapter_tstate_t   *ts        = tunnelGetState(adapter);
        local_idle_table_t *tables[1] = {stage < 2 ? localIdleTableCreate(env.loop) : NULL};
        ts->idle_tables               = tables;
        ts->domain_resolver_tunnel    = resolver;
        adapter->lstate_offset        = resolver->lstate_size;
        tunnel_chain_t *chain         = tunnelchainCreate(1);
        chain->sum_line_state_size    = resolver->lstate_size + adapter->lstate_size;
        tunnelchainFinalize(chain);
        adapter->chain = resolver->chain = chain;
        line_t *line                     = lineCreate(tunnelchainGetLinePools(chain), 0);
        lineRef(line);
        address_context_t *dest = lineGetDestinationAddressContext(line);
        addresscontextSetIpAddress(dest, "127.0.0.1");
        addresscontextSetPort(dest, 443);
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);

        if (stage < 3)
        {
            wloopCloseNormalAdmission(env.loop);
            tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleOwnedChildStop());
            wloopQuiesceNormalWork(env.loop);
            if (stage == 0)
                tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleOwnedChildStop());
        }
        else
        {
            idle_timer_stop = stage == 3 ? kIdleTimerStopBeforeAdd : kIdleTimerStopAfterAdd;
        }
        local_idle_table_t *old_table = tables[0];
        uint32_t            ios       = wloopNIOS(env.loop);
        late_init_finishes            = 0;
        capture_connect_socket        = true;
        created_connect_fd            = -1;
        // A final protocol replay can initialize this resolver prefix during drain.
        tunnelUpStreamInit(resolver, line);
        capture_connect_socket = false;
        twfRequire(idle_timer_stop == kIdleTimerStopNone, "Init did not reach its first idle timer admission");
        twfRequire(! lineIsAlive(line) && late_init_finishes == 1 && twfLineRefCount(line) == 1,
                   "late Init did not finish its borrowed line exactly once");
        twfRequireLineStateZeroed(line, resolver, "late Init left resolver state alive");
        twfRequire((stage == 4 ? tables[0] != NULL : tables[0] == old_table) &&
                       (tables[0] == NULL || localidletableGetItemCount(tables[0]) == 0) && wloopNIOS(env.loop) == ios,
                   "late Init retained an unexpected idle table, item or socket watcher");
        twfRequire(created_connect_fd < 0 || (fcntl(created_connect_fd, F_GETFD) == -1 && errno == EBADF),
                   "late Init retained its transient connector descriptor");
        lineUnref(line);
        tcpconnectorTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleOwnedChildStop());
        wloopQuiesceNormalWork(env.loop);
        tcpconnectorTunnelOnWorkerStop(adapter, 0, wwLifecycleOwnedChildStop());
        twfRequire(tables[0] == NULL && wloopNTimers(env.loop) == 0 && late_init_finishes == 1,
                   "connector Stop retained a timer or repeated borrowed Finish");
        tunnelchainDestroy(chain);
        resolver->onDestroy(resolver, wwLifecycleStartupRollback());
        memoryFree(resolver_node.type);
        tunnelDestroy(adapter);
        tunnelDestroy(neighbor);
        twfWorkerEnvTeardown(&env);
    }
}
#endif

#ifdef TCP_PAUSE_TEST_LISTENER
static char   accepted_log[1024];
static size_t accepted_log_length;
static unsigned accepted_results_destroyed;
static unsigned accepted_finishes;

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
    ++accepted_results_destroyed;
    memoryFree(result);
}

static void pauseDuringInit(tunnel_t *t, line_t *line)
{
    discard t;
    expected_line = line;
    linePreferOrdinaryReadUpstream(line);
    tcplistenerTunnelDownStreamPause(adapter, line);
}

static void acceptDrainFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == neighbor && line == expected_line, "accept drain finished the wrong line or neighbor");
    twfRequireLineStateZeroed(line, adapter, "accept drain sent Finish before clearing local state");
    ++accepted_finishes;
}

static void runAcceptedAdmissionCase(void)
{
    for (idle_timer_stop_e stage = kIdleTimerStopNone; stage <= kIdleTimerStopAfterAdd; ++stage)
    {
        twfSetCase(stage == kIdleTimerStopNone        ? "TcpListener refuses a detached socket with an existing table"
                   : stage == kIdleTimerStopBeforeAdd ? "TcpListener retires an attached socket on timer refusal"
                                                      : "TcpListener drains a line after admitted table publication");
        twf_worker_env_t env;
        twfWorkerEnvSetup(&env, 4096, 64);
        twfRequire(wloopPrepareWakeup(env.loop), "failed to prepare listener fixture wakeup");
        adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
        neighbor = tunnelCreate(NULL, 0, 0);
        twfRequire(adapter != NULL && neighbor != NULL, "failed to create accept fixture");
        tunnelBind(adapter, neighbor);
        neighbor->fnInitU = pauseDuringInit;
        neighbor->fnFinU  = acceptDrainFinish;

        adapter_tstate_t   *ts        = tunnelGetState(adapter);
        local_idle_table_t *old_table = stage == kIdleTimerStopNone ? localIdleTableCreate(env.loop) : NULL;
        local_idle_table_t *tables[1] = {old_table};
        ts->idle_tables               = tables;
        ts->initial_idle_timeout_ms   = 60000;
        tunnel_chain_t *chain         = tunnelchainCreate(1);
        chain->sum_line_state_size    = adapter->lstate_size;
        tunnelchainFinalize(chain);
        adapter->chain     = chain;
        const size_t lines = masterpoolGetCheckedOut(chain->masterpool_line_pool);
        const size_t wios  = masterpoolGetCheckedOut(env.wios_master);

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
        wevent_t event = {.loop = env.loop, .userdata = result};
        expected_line  = NULL;
        accepted_results_destroyed = 0;
        accepted_finishes          = 0;

        if (stage == kIdleTimerStopNone)
        {
            twfRequire(wloopCloseNormalAdmission(env.loop), "failed to request stop before accept delivery");
            wloopBeginQuiesce(env.loop);
            tcplistenerTunnelOnQuiesceRequest(adapter, wwLifecycleOwnedChildStop());
        }
        idle_timer_stop = stage;
        tcplistenerOnInboundConnected(&event);
        twfRequire(idle_timer_stop == kIdleTimerStopNone && accepted_results_destroyed == 1,
                   "accept did not settle the transferred result at the requested checkpoint");
        if (stage == kIdleTimerStopAfterAdd)
        {
            twfRequire(expected_line != NULL && tables[0] != NULL && localidletableGetItemCount(tables[0]) == 1 &&
                           wloopNTimers(env.loop) == 1 && accepted_finishes == 0,
                       "accepted table or line was lost before worker cleanup");
            lineRef(expected_line);
        }
        else
        {
            twfRequire(expected_line == NULL && tables[0] == old_table &&
                           (old_table == NULL || localidletableGetItemCount(old_table) == 0) &&
                           masterpoolGetCheckedOut(env.wios_master) == wios,
                       "accept refusal published a line, table, or retained WIO");
        }

        tcplistenerTunnelOnWorkerQuiesce(adapter, 0, wwLifecycleOwnedChildStop());
        wloopQuiesceNormalWork(env.loop);
        tcplistenerTunnelOnWorkerStop(adapter, 0, wwLifecycleOwnedChildStop());
        if (stage == kIdleTimerStopAfterAdd)
        {
            twfRequire(! lineIsAlive(expected_line) && accepted_finishes == 1,
                       "accept drain failed to destroy its owned line after exactly one next Finish");
            lineUnref(expected_line);
            expected_line = NULL;
        }
        else
        {
            twfRequire(accepted_finishes == 0, "accept refusal finished a neighbor before Init");
        }
        twfRequire(tables[0] == NULL && wloopNTimers(env.loop) == 0 &&
                       masterpoolGetCheckedOut(chain->masterpool_line_pool) == lines &&
                       fcntl(sockets[0], F_GETFD) == -1 && errno == EBADF,
                   "listener Stop retained an idle timer, owned line or accepted fd");

        close(sockets[1]);
        tunnelchainDestroy(chain);
        tunnelDestroy(adapter);
        tunnelDestroy(neighbor);
        twfWorkerEnvTeardown(&env);
    }
}

static void runAcceptedInitPauseCase(bool ipv6)
{
    twfSetCase(ipv6 ? "TcpListener logs complete accepted IPv6 address and preserves Init Pause"
                    : "TcpListener preserves Pause received during accepted-line Init");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 64);
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "failed to create accepted-log fixture");
    loggerSetLevel(logger, LOG_LEVEL_DEBUG);
    loggerSetHandler(logger, captureAcceptedLog);
    accepted_log_length = 0;
    accepted_log[0]     = '\0';
    adapter             = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor            = tunnelCreate(NULL, 0, 0);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create accept fixture");
    tunnelBind(adapter, neighbor);
    neighbor->fnInitU             = pauseDuringInit;
    adapter_tstate_t   *ts        = tunnelGetState(adapter);
    local_idle_table_t *tables[1] = {NULL};
    ts->idle_tables               = tables;
    ts->initial_idle_timeout_ms   = 60000;
    tunnel_chain_t *chain         = tunnelchainCreate(1);
    chain->sum_line_state_size    = adapter->lstate_size;
    tunnelchainFinalize(chain);
    adapter->chain = chain;
    chain->supports_splice = WW_HAVE_SPLICE;
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "accept socketpair failed");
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
    tcplistenerOnInboundConnected(&event);
    twfRequire(expected_line != NULL, "accepted line did not receive Init");
    twfRequire(strstr(accepted_log, ipv6 ? "[2001:db8:1122:3344:5566:7788:99aa:bbcc]:1234" : "127.0.0.1:1234") != NULL,
               "accepted debug log truncated the local address or lost the logical port");
    twfRequire(memoryCompare(wioGetLocaladdrU(io), &local, sockaddrLen(&local)) == 0,
               "accepted debug logging changed the socket's local address");
    adapter_lstate_t *ls = lineGetState(expected_line, adapter);
    twfRequire(ls->read_paused && ! (io->events & WW_READ), "accept restarted reads after Init Pause");
    twfRequire(! wioIsSpliceEnabled(io), "Init preference was not applied before starting reads");
    tcplistenerTunnelDownStreamResume(adapter, expected_line);
    twfRequire(! ls->read_paused && (io->events & WW_READ), "genuine Resume did not enable reads");
    finishLine(expected_line);
    expected_line = NULL;
    localidletableDestroy(tables[0]);
    close(sockets[1]);
    tunnelchainDestroy(chain);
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

static void preferencePayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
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
    tcpconnectorOnOutBoundConnected(fixture.io);
#endif
    sbuf_t *empty = bufferpoolGetSmallBuffer(fixture.env.pool);
    submit(fixture.line, empty);
    twfRequire(wioIsSpliceEnabled(fixture.io), "opposite-direction preference changed this socket");
    preference_reads = 0;
    for (unsigned i = 0; i < 3; ++i)
    {
        twfRequire(send(fixture.peer, "abc", 3, 0) == 3, "failed to feed adapter preference test");
        for (unsigned attempt = 0; attempt < 32 && preference_reads == i; ++attempt)
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(preference_reads == i + 1, "adapter did not deliver preference input");
        twfRequire(wioIsSpliceEnabled(fixture.io) == (i == 0), "receive did not apply ordinary-read preference");
    }
    // Resume observes a request made while reads are stopped, before another read.
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelDownStreamPause(adapter, fixture.line);
#else
    tcpconnectorTunnelUpStreamPause(adapter, fixture.line);
#endif
    twfRequire(wioEnableSplice(fixture.io) == 0, "could not switch stopped WIO mode");
#ifdef TCP_PAUSE_TEST_LISTENER
    tcplistenerTunnelDownStreamResume(adapter, fixture.line);
#else
    tcpconnectorTunnelUpStreamResume(adapter, fixture.line);
#endif
    twfRequire(! wioIsSpliceEnabled(fixture.io), "Resume did not reapply the persistent preference");
    progressTeardown(&fixture);
}
#endif

int main(int argc, char **argv)
{
    if (argc == 2 && stringCompare(argv[1], "--loopback") == 0)
    {
        runPausedLoopbackClose(false, true, false);
        runPausedLoopbackClose(false, false, false);
        runPausedLoopbackClose(true, true, false);
        runPausedLoopbackClose(false, true, true);
        return 0;
    }
    twfRequire(argc == 1, "expected no arguments or --loopback in a private network namespace");
    runCapacityCase();
    runWriteCompletionCase(false);
    runWriteCompletionCase(true);
    runActiveWriteChargeCase(false);
    runActiveWriteChargeCase(true);
    runSmallPartialWriteCase();
    runQueuedWriteFailureCase();
    runDirectWriteFailureReentryCase();
#ifndef TCP_PAUSE_TEST_LISTENER
    runEstReentryCase(false);
    runEstReentryCase(true);
    runCloseLingerPendingConnectCase();
    runConnectingSmallPartialCase();
    runConnectingThresholdCase(false);
    runConnectingThresholdCase(true);
    runLateInitCase();
    runResolverPreEstCase(false);
    runResolverPreEstCase(true);
#endif
#ifdef TCP_PAUSE_TEST_LISTENER
    runAcceptedAdmissionCase();
    runAcceptedInitPauseCase(false);
    runAcceptedInitPauseCase(true);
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
    return 0;
}
