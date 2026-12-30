/*
 * Covers: iocp native.
 * Cases: testDirectStreamWriteAdmission, testDirectDatagramWriteAdmission,
 * testCrossLoopNestedWriteAdmission, testAcceptedCrossLoopWriteCallbackAuthority,
 * testCrossLoopCloseSettlement, testNestedCrossLoopCloseUsesOwnerThread, testEchoRoundTrip,
 * testCloseListenerFromAccept; the driver lists the remaining cases
 * CTest: waterwall.iocp_native
 * Organization: Accept, connect, read, write and close cases exercise one IOCP backend with shared
 * completion/fault seams. Splitting those operations would separate the cross-operation lifetime checks
 * from their counters.
 */
#include "wevent.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
// Native IOCP backend correctness tests (Windows-only, EVENT_IOCP).
//
// These exercise the invariants from iocp-implementation-plan.md that the wepoll
// default backend cannot cover:
//   * terminal notification and descriptor release finish inside read/accept callbacks;
//   * closing a listener from the first accept callback drains the other posted
//     AcceptEx records (their cancellation completions) without callbacks;
//   * destroying a loop with operations still posted drains the kernel before
//     freeing memory;
//   * read-stop suppresses a receive that IOCP already dequeued;
//   * TCP Pause holds data until Resume. Only a waiting source watches for EOF during Pause.
//   * ConnectEx and callback-driven close keep the pending cursor valid;
//   * ConnectEx accepts a socket that was already bound to a source address;
//   * async DNS polls and reads c-ares sockets without IOCP readiness callbacks;
//   * TCP writes use one active WSASend and preserve queued data across callbacks;
//   * full TCP reads promote the next posted buffer before a callback restarts reading;
//   * direct datagram and TCP writes stop at normal-admission closure;
//   * per-IO and loop-wide operation accounting returns to a clean baseline.
//
// The test only builds/runs when the native IOCP backend is selected
// (windows-iocp preset). Under any other backend it is an empty success so the
// same CMake wiring is harmless.

#include "wlibc.h"

#if ! defined(EVENT_IOCP)
int main(void)
{
    testCaseSet("iocp_native_test");
    // Native IOCP not selected: nothing to test.
    return 0;
}
#else

#include "wwapi.h"

#ifdef WW_IOCP_TEST_TCP_ADAPTER
#include "TcpAdapterCommon/adapter_io.h"
#endif

#include "async_dns.h"
#include "buffer_pool_internal.h"
#include "fixtures/worker_registry_fixture.h"
#include "iowatcher.h"
#include "overlapio.h"
#include "threadsafe_generic_pool.h"
#include "werr.h"
#include "wloop_internal.h"
#include "wsocket.h"

#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>


// ---------------------------------------------------------------------------
// Shared pool scaffolding (mirrors the other event-loop unit tests).
// ---------------------------------------------------------------------------

typedef struct env_s
{
    master_pool_t             *large_master;
    master_pool_t             *small_master;
    master_pool_t             *medium_master;
    master_pool_t             *splice_master;
    master_pool_t             *wio_master;
    buffer_pool_t             *buffer_pool;
    threadsafe_generic_pool_t *wio_pool;
    threadsafe_generic_pool_t *wio_pools[2];
    test_worker_registry_t     worker_registry;
    uint32_t                   saved_workers_count;
} env_t;

enum
{
    kTestSmallBufferSize  = 128,
    kTestMediumBufferSize = 512,
    kTestLargeBufferSize  = 8192,
    kWakeOperationCount   = 1
};

static void envSetup(env_t *env)
{
    env->large_master  = masterpoolCreateWithCapacity(64);
    env->small_master  = masterpoolCreateWithCapacity(64);
    env->medium_master = masterpoolCreateWithCapacity(64);
    env->splice_master = masterpoolCreateWithCapacity(64);
    env->wio_master    = masterpoolCreateWithCapacity(64);
    env->buffer_pool   = bufferpoolCreate(env->large_master,
                                        env->medium_master,
                                        env->small_master,
                                        64,
                                        kTestLargeBufferSize,
                                        kTestMediumBufferSize,
                                        kTestSmallBufferSize,
                                        8192,
                                        8192);
    require(env->buffer_pool != NULL, "test buffer pool creation failed");
    env->wio_pool      = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wio_master, sizeof(wio_t), 64);
    env->wio_pools[0]  = env->wio_pool;
    env->wio_pools[1]  = env->wio_pool;

    env->saved_workers_count = GSTATE.workers_count;
    GSTATE.workers_count     = 2; // two ordinary event workers
    testWorkerRegistryInstall(&env->worker_registry);
    GSTATE.shortcut_wios_pools = env->wio_pools;
    testWorkerBindWID(0);
}

static void envTeardown(env_t *env)
{
    testWorkerUnbindWID();
    GSTATE.shortcut_wios_pools = NULL;
    testWorkerRegistryRestore(&env->worker_registry);
    GSTATE.workers_count = env->saved_workers_count;
    threadsafegenericpoolDestroy(env->wio_pool);
    bufferpoolDestroy(env->buffer_pool);
    masterpoolMakeEmpty(env->wio_master);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolDestroy(env->wio_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
}

static wloop_t *createRunningTestLoop(env_t *env, long wid)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, wid);
    require(loop != NULL, "test loop create failed");
    require(wloopPrepareWakeup(loop), "failed to prepare the owner wake channel");
    // These tests drive individual event turns instead of entering wloopRun().
    // Publish the same running state so timer callbacks are eligible to run.
    atomicStoreExplicit(&loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    return loop;
}

// Drive the loop until all user I/O records have retired. The owner wake read remains posted.
static bool pumpUntilOnlyWakeOperationRemains(wloop_t *loop, int max_iterations)
{
    for (int i = 0; i < max_iterations; ++i)
    {
        if (wloopGetIocpLiveOperations(loop) == kWakeOperationCount)
        {
            return true;
        }
        wloopProcessEvents(loop, 10);
    }
    return wloopGetIocpLiveOperations(loop) == kWakeOperationCount;
}

static void runWakeProducer(unsigned(__stdcall *produce)(void *), void *context)
{
    HANDLE producer = (HANDLE) _beginthreadex(NULL, 0, produce, context, 0, NULL);
    require(producer != NULL, "failed to start the foreign wake producer");
    require(WaitForSingleObject(producer, 5000) == WAIT_OBJECT_0, "foreign wake producer did not finish");
    DWORD exit_code = 1;
    require(GetExitCodeThread(producer, &exit_code) && exit_code == 0, "foreign wake producer failed");
    CloseHandle(producer);
}

typedef struct pre_run_wake_state_s
{
    wloop_t     *loop;
    unsigned int deliveries;
} pre_run_wake_state_t;

static void deliverPreRunWake(wevent_t *event)
{
    pre_run_wake_state_t *state = weventGetUserdata(event);
    require(weventGetLoop(event) == state->loop && currentThreadOwnsWorker(0),
            "pre-run wake did not dispatch on its owner loop");
    state->deliveries++;
}

static unsigned __stdcall postBeforeWakeDispatch(void *arg)
{
    pre_run_wake_state_t *state = arg;
    wevent_t              event = {.cb = deliverPreRunWake, .userdata = state};
    require(! currentThreadIsWorker(), "pre-run wake producer unexpectedly owned a worker");
    require(wloopPostEvent(state->loop, &event), "foreign pre-run post was refused");
    return 0;
}

static void testPreRunPostDefersNativeWakeRead(env_t *env, bool run_owner)
{
    wloop_t *loop = wloopCreate(WLOOP_FLAG_RUN_ONCE, env->buffer_pool, 0);
    require(loop != NULL, "pre-run wake loop create failed");

    pre_run_wake_state_t state = {.loop = loop};
    runWakeProducer(postBeforeWakeDispatch, &state);
    require(loop->eventfds[0] >= 0 && loop->eventfds[1] >= 0 && loop->wakeup_pending && loop->custom_events.size == 1,
            "foreign pre-run post did not leave its queued event and wake token");
    require(loop->ios.maxsize == 0 && loop->iowatcher == NULL && wloopGetIocpLiveOperations(loop) == 0 &&
                wloopGetIocpPostedOperations(loop) == 0,
            "foreign pre-run producer created a WIO or native wake receive before exiting");

    const int descriptors[] = {loop->eventfds[0], loop->eventfds[1]};
    if (run_owner)
    {
        for (int i = 0; i < 20 && state.deliveries == 0; ++i)
        {
            require(wloopRun(loop) == kWLoopRunNoEvents, "owner run failed to take over the pre-run wake");
        }
        require(state.deliveries == 1 && event_queue_empty(&loop->custom_events) && ! loop->wakeup_pending &&
                    wloopGetIocpLiveOperations(loop) == kWakeOperationCount &&
                    wloopGetIocpPostedOperations(loop) == kWakeOperationCount,
                "owner did not deliver the accepted event and maintain its native wake read");
    }

    wloopDestroy(&loop);
    require(loop == NULL && state.deliveries == (unsigned int) run_owner, "pre-run wake did not settle at teardown");
    for (size_t i = 0; i < ARRAY_SIZE(descriptors); ++i)
    {
        int type;
        int type_length = sizeof(type);
        require(getsockopt(descriptors[i], SOL_SOCKET, SO_TYPE, (char *) &type, &type_length) == SOCKET_ERROR &&
                    socketERRNO() == WSAENOTSOCK,
                "pre-run wake leaked a socket at teardown");
    }
}

static unsigned __stdcall postToClosedWakeReader(void *arg)
{
    wloop_t *loop  = arg;
    wevent_t event = {0};
    require(! wloopPostEvent(loop, &event), "foreign normal post accepted without a wake reader");
    require(! wloopPostControlEvent(loop, &event), "foreign control post accepted without a wake reader");
    require(! wloopRequestQuiesce(loop) && wloopQuiesceRequested(loop), "unavailable wake did not settle stop");
    require(wloopRequestQuiesce(loop), "repeat of the accepted stop request did not coalesce");
    return 0;
}

static void testClosedWakeReaderRejectsForeignPosts(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(wloopProcessEvents(loop, 0) >= 0, "loop did not begin single-step dispatch");

    require(loop->eventfds[0] >= 0 && loop->eventfds[1] >= 0, "wake transport was missing at dispatch handoff");
    wio_t *reader = loop->ios.ptr[loop->eventfds[0]];
    require(wloopIOIsWakeReader(reader) && wioGetIocpLiveRecords(reader) == 1,
            "wake transport did not own a native receive");
    const int fd = wioGetFD(reader);
    require(wioClose(reader) == 0 && ! wioExists(loop, fd) && wloopGetIocpLiveOperations(loop) == 1,
            "wake reader close did not retain the canceled native receive");

    runWakeProducer(postToClosedWakeReader, loop);

    require(loop->eventfds[0] == -1 && loop->eventfds[1] == -1 && ! loop->wakeup_pending && loop->intern_nevents == 0 &&
                event_queue_empty(&loop->custom_events) && event_queue_empty(&loop->control_events),
            "closing the reader did not revoke the wake transport without queue publication");
    for (int i = 0; i < 200 && wloopGetIocpLiveOperations(loop) != 0; ++i)
    {
        require(iowatcherPollEvents(loop, 10) >= 0, "poll failed while retiring the canceled wake receive");
    }
    require(wloopGetIocpLiveOperations(loop) == 0 && wloopGetIocpPostedOperations(loop) == 0,
            "the canceled wake receive did not retire exactly once");

    wloopQuiesceNormalWork(loop);
    wloopDestroy(&loop);
}

static uint16_t boundPort(wio_t *server)
{
    sockaddr_u addr;
    socklen_t  len = sizeof(addr);
    memoryZero(&addr, sizeof(addr));
    require(getsockname(wioGetFD(server), &addr.sa, &len) == 0, "getsockname on listener failed");
    return sockaddrPort(&addr);
}

static SOCKET connectClient(uint16_t port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    require(s != INVALID_SOCKET, "client socket() failed");

    struct sockaddr_in sin;
    memoryZero(&sin, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_port        = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(connect(s, (struct sockaddr *) &sin, sizeof(sin)) == 0, "client connect() failed");

    DWORD tmo = 2000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *) &tmo, sizeof(tmo));
    return s;
}

static sbuf_t *makeFilledBuffer(buffer_pool_t *pool, char value, uint32_t len)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(pool);
    require(len <= sbufGetWritableCapacity(buf), "test payload exceeds the large-buffer capacity");
    memorySet(sbufGetMutablePtr(buf), value, len);
    sbufSetLength(buf, len);
    return buf;
}

static void setSocketNonblocking(SOCKET socket)
{
    u_long enabled = 1;
    require(ioctlsocket(socket, FIONBIO, &enabled) == 0, "ioctlsocket(FIONBIO) failed");
}

static uint32_t largeBufferCacheCount(buffer_pool_t *pool)
{
    uint32_t large_count = 0;
    uint32_t small_count = 0;
    bufferpoolCachedTierCountsForTest(pool, &large_count, &small_count, NULL, NULL);
    discard small_count;
    return large_count;
}

static void warmLargeBufferCache(buffer_pool_t *pool)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(pool);
    bufferpoolReuseBuffer(pool, buf);
}

// Count the receives that represent a live logical read: not canceled, still
// owned by the kernel or waiting for dispatch. Mirrors the backend's own
// invariant so the tests below can assert it directly.
static uint32_t liveUncancelledReceives(const wio_t *io)
{
    uint32_t count = 0;
    for (const woverlapped_t *record = io->iocp_posted_head; record != NULL; record = record->posted_next)
    {
        if (record->kind == WOVERLAPPED_RECV && record->cancel_reason == WOVERLAPPED_NOT_CANCELED)
        {
            count++;
        }
    }
    for (const woverlapped_t *record = io->iocp_completed_head; record != NULL; record = record->completed_next)
    {
        if (record->kind == WOVERLAPPED_RECV && record->cancel_reason == WOVERLAPPED_NOT_CANCELED)
        {
            count++;
        }
    }
    return count;
}

typedef struct direct_write_state_s
{
    wio_t   *conn;
    wloop_t *loop;
    HANDLE   start_closure;
    HANDLE   closer;
    int      hook_calls;
    int      write_callbacks;
    int      close_callbacks;
} direct_write_state_t;

static void requestStopAfterDirectSend(wio_t *io)
{
    direct_write_state_t *state = weventGetUserdata(io);
    state->hook_calls++;
    require(wloopRequestQuiesce(io->loop), "failed to request shutdown after a direct send");
}

static void requestStopAfterSendPublication(wio_t *io)
{
    direct_write_state_t *state = weventGetUserdata(io);
    state->hook_calls++;
    if (io->iocp_send_active != NULL && ! wloopQuiesceRequested(io->loop))
    {
        require(wloopRequestQuiesce(io->loop), "failed to request shutdown after send publication");
    }
}

static void directWriteCallback(wio_t *io)
{
    direct_write_state_t *state = weventGetUserdata(io);
    state->write_callbacks++;
}

static void directWriteCloseCallback(wio_t *io)
{
    direct_write_state_t *state = weventGetUserdata(io);
    state->close_callbacks++;
}

static void directWriteAccept(wio_t *connio)
{
    direct_write_state_t *state = weventGetUserdata(connio);
    require(state->conn == NULL, "direct-write test accepted more than one connection");
    state->conn = connio;
}

static void testDirectStreamWriteAdmission(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "direct stream-write loop create failed");

    direct_write_state_t state  = {0};
    wio_t               *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "direct stream-write server create failed");
    weventSetUserData(server, &state);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(state.conn != NULL, "direct stream-write connection was not accepted");
    wioSetCallBackWrite(state.conn, directWriteCallback);
    wioSetCallBackClose(state.conn, directWriteCloseCallback);

    warmLargeBufferCache(env->buffer_pool);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    wioIocpTestSetAfterDirectSendHook(requestStopAfterDirectSend);
    require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 's', 1)) == 1,
            "synchronous stream send did not complete directly");
    wioIocpTestSetAfterDirectSendHook(NULL);

    char received = 0;
    require(recv(client, &received, 1, 0) == 1 && received == 's', "direct stream send did not reach the peer");
    require(state.hook_calls == 1, "direct stream send did not reach the admission boundary");
    require(state.write_callbacks == 1 && wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop),
            "a stop request interrupted the admitted stream write callback");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "direct stream send did not return its buffer exactly once");

    wloopBeginQuiesce(loop);
    require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 'z', 0)) == -1,
            "zero-length TCP write was accepted after normal admission closed");
    require(wioIsOpened(state.conn) && state.close_callbacks == 0,
            "rejected zero-length TCP write closed the WIO or invoked its close callback");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "rejected zero-length TCP write did not return its buffer exactly once");

    require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 'x', 1)) == -1,
            "stream write was accepted after normal admission closed");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "rejected stream write did not return its buffer exactly once");

    wloopDestroy(&loop);
    closesocket(client);
}

static SOCKET createBoundUdpReceiver(sockaddr_u *address)
{
    SOCKET receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    require(receiver != INVALID_SOCKET, "direct datagram receiver socket failed");

    struct sockaddr_in bind_address;
    memoryZero(&bind_address, sizeof(bind_address));
    bind_address.sin_family      = AF_INET;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(bind(receiver, (const struct sockaddr *) &bind_address, sizeof(bind_address)) == 0,
            "direct datagram receiver bind failed");

    socklen_t address_len = sizeof(*address);
    memoryZero(address, sizeof(*address));
    require(getsockname(receiver, &address->sa, &address_len) == 0, "direct datagram receiver address lookup failed");
    DWORD timeout = 2000;
    setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, (const char *) &timeout, sizeof(timeout));
    return receiver;
}

static void testDirectDatagramWriteAdmission(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "direct datagram-write loop create failed");

    direct_write_state_t state  = {0};
    wio_t               *sender = wloopCreateUdpServer(loop, "127.0.0.1", 0);
    require(sender != NULL, "direct datagram sender create failed");
    weventSetUserData(sender, &state);
    wioSetCallBackWrite(sender, directWriteCallback);

    sockaddr_u receiver_address;
    SOCKET     receiver = createBoundUdpReceiver(&receiver_address);

    warmLargeBufferCache(env->buffer_pool);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    wioIocpTestSetAfterDirectSendHook(requestStopAfterDirectSend);
    require(wioWriteDatagram(sender, makeFilledBuffer(env->buffer_pool, 'd', 1), &receiver_address) == 1,
            "synchronous datagram send did not complete directly");
    wioIocpTestSetAfterDirectSendHook(NULL);

    char received = 0;
    require(recv(receiver, &received, 1, 0) == 1 && received == 'd', "direct datagram did not reach the peer");
    require(state.hook_calls == 1, "direct datagram did not reach the admission boundary");
    require(state.write_callbacks == 1 && wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop),
            "a stop request interrupted the admitted datagram write callback");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "direct datagram send did not return its buffer exactly once");

    wloopBeginQuiesce(loop);
    require(wioWriteDatagram(sender, makeFilledBuffer(env->buffer_pool, 'x', 1), &receiver_address) == -1,
            "datagram write was accepted after normal admission closed");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "rejected datagram write did not return its buffer exactly once");

    wloopDestroy(&loop);
    closesocket(receiver);
}

static int WSAAPI immediateTruncatedReceive(SOCKET socket, WSAMSG *message, DWORD *bytes, OVERLAPPED *op,
                                            LPWSAOVERLAPPED_COMPLETION_ROUTINE callback)
{
    discard socket;
    discard message;
    discard bytes;
    discard op;
    discard callback;
    WSASetLastError(WSAEMSGSIZE);
    return SOCKET_ERROR;
}

static void readAfterTruncatedDatagram(wio_t *io, sbuf_t *buf)
{
    unsigned *reads = weventGetUserdata(io);
    require(sbufGetLength(buf) == 1 && *(const char *) sbufGetRawPtr(buf) == 'v',
            "truncated datagram reached the user callback");
    sockaddr_u destination, reply_source;
    require(wioGetDatagramLocalAddresses(io, &destination, &reply_source) && destination.sa.sa_family == AF_INET &&
                destination.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && sockaddrCmpIP(&destination, &reply_source),
            "valid datagram lost its unicast addresses");
    ++*reads;
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
}

static woverlapped_t *dequeueTrackedReceive(wio_t *listener)
{
    for (unsigned i = 0; i < 200 && listener->iocp_completed_head == NULL; ++i)
        require(iowatcherPollEvents(listener->loop, 10) >= 0, "UDP completion poll failed");
    woverlapped_t *record = listener->iocp_completed_head;
    require(record != NULL && record->udp_receive != NULL, "tracked UDP receive did not complete");
    return record;
}

static void testTrackedUdpTruncation(env_t *env)
{
    wloop_t *loop     = createRunningTestLoop(env, 0);
    wio_t   *listener = wloopCreateUdpServer(loop, "0.0.0.0", 0);
    require(listener != NULL && wioEnableDatagramLocalAddress(listener), "tracked UDP listener setup failed");
    unsigned reads = 0;
    weventSetUserData(listener, &reads);
    wioSetCallBackRead(listener, readAfterTruncatedDatagram);

    // Provider-dependent on Windows. Force one immediate error before posting
    // a real receive, then let an oversized UDP datagram complete that receive.
    LPFN_WSARECVMSG receive = listener->udp_recvmsg;
    listener->udp_recvmsg   = immediateTruncatedReceive;
    require(wioReadOnce(listener) == 0, "immediate truncation closed the UDP listener");
    listener->udp_recvmsg = receive;
    discard dequeueTrackedReceive(listener);
    wloopProcessEvents(loop, 0);
    require(reads == 0 && liveUncancelledReceives(listener) == 1 && wioIsOpened(listener),
            "immediate truncation consumed the one-shot read");

    sockaddr_u dest;
    require(sockaddrSetIpAddressPort(&dest, "127.0.0.1", boundPort(listener)) == 0, "UDP test address setup failed");
    SOCKET client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    require(client != INVALID_SOCKET, "UDP truncation test client creation failed");
    char oversized[kTestLargeBufferSize + 1] = {0};
    require(sendto(client, oversized, sizeof(oversized), 0, &dest.sa, sizeof(dest.sin)) == sizeof(oversized),
            "could not send oversized UDP datagram");
    woverlapped_t *truncated = dequeueTrackedReceive(listener);
    require(truncated->buf.len < sizeof(oversized) &&
                (truncated->error == 0 || udpWinIsTruncationError(truncated->error)),
            "oversized UDP datagram did not reach the posted receive");
    // Exercise the Win32 status from GetQueuedCompletionStatus regardless of
    // which status or flags the local Winsock provider returned for this packet.
    truncated->error = ERROR_MORE_DATA;
    wloopProcessEvents(loop, 0);
    require(reads == 0 && liveUncancelledReceives(listener) == 1 && wioIsOpened(listener),
            "truncated completion consumed the one-shot read");
    require(sendto(client, "v", 1, 0, &dest.sa, sizeof(dest.sin)) == 1, "could not send valid UDP datagram");
    for (unsigned i = 0; i < 200 && reads == 0; ++i)
        wloopProcessEvents(loop, 10);
    require(reads == 1 && liveUncancelledReceives(listener) == 0 && wioIsOpened(listener),
            "one-shot receive did not deliver the valid UDP datagram exactly once");
    closesocket(client);
    wioClose(listener);
    wloopDestroy(&loop);
}

typedef struct cross_loop_write_state_s
{
    wio_t         *target;
    buffer_pool_t *pool;
    int            result;
} cross_loop_write_state_t;

static void crossLoopWriteEvent(wevent_t *event)
{
    cross_loop_write_state_t *state = weventGetUserdata(event);
    state->result                   = wioWrite(state->target, makeFilledBuffer(state->pool, 'c', 1));
}

static void testCrossLoopNestedWriteAdmission(env_t *env)
{
    wloop_t *loop_a = createRunningTestLoop(env, 0);
    wloop_t *loop_b = createRunningTestLoop(env, 0);
    require(loop_a != NULL && loop_b != NULL, "cross-loop IOCP fixture creation failed");

    direct_write_state_t accept_state = {0};
    wio_t               *server       = wloopCreateTcpServer(loop_b, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "cross-loop IOCP listener creation failed");
    weventSetUserData(server, &accept_state);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && accept_state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop_b, 10);
    }
    require(accept_state.conn != NULL, "cross-loop IOCP connection was not accepted");

    cross_loop_write_state_t write_state = {.target = accept_state.conn, .pool = env->buffer_pool, .result = 0};
    require(wloopRequestQuiesce(loop_b), "failed to request cross-loop IOCP quiescence");
    wloopBeginQuiesce(loop_b);
    wevent_t event;
    memoryZero(&event, sizeof(event));
    event.loop = loop_a;
    event.cb   = crossLoopWriteEvent;
    weventSetUserData(&event, &write_state);
    require(wloopPostEvent(loop_a, &event), "failed to post cross-loop IOCP write callback");
    discard wloopProcessEvents(loop_a, 0);
    require(write_state.result == -1, "a loop-A callback borrowed normal-write authority for loop B");
    require(wioIsOpened(accept_state.conn), "rejected cross-loop IOCP write closed the target WIO");

    wloopDestroy(&loop_a);
    wloopDestroy(&loop_b);
    closesocket(client);
}

typedef struct accepted_cross_loop_state_s
{
    wloop_t       *loop_a;
    wloop_t       *loop_b;
    wio_t         *target;
    buffer_pool_t *pool;
    int            result;
    unsigned int   callbacks;
    bool           callback_saw_a;
    bool           callback_saw_b;
    bool           outer_restored_a;
    bool           outer_retained_b;
} accepted_cross_loop_state_t;

static void acceptedCrossLoopWriteCallback(wio_t *io)
{
    accepted_cross_loop_state_t *state = weventGetUserdata(io);
    state->callbacks++;
    state->callback_saw_a = wloopCurrentThreadInNormalCallback(state->loop_a);
    state->callback_saw_b = wloopCurrentThreadInNormalCallback(state->loop_b);
}

static void acceptedCrossLoopWriteEvent(wevent_t *event)
{
    accepted_cross_loop_state_t *state = weventGetUserdata(event);
    state->result                      = wioWrite(state->target, makeFilledBuffer(state->pool, 'a', 1));
    state->outer_restored_a            = wloopCurrentThreadInNormalCallback(state->loop_a);
    state->outer_retained_b            = wloopCurrentThreadInNormalCallback(state->loop_b);
}

static void testAcceptedCrossLoopWriteCallbackAuthority(env_t *env)
{
    wloop_t *loop_a = createRunningTestLoop(env, 0);
    wloop_t *loop_b = createRunningTestLoop(env, 0);
    require(loop_a != NULL && loop_b != NULL, "accepted cross-loop IOCP fixture creation failed");

    direct_write_state_t accept_state = {0};
    wio_t               *server       = wloopCreateTcpServer(loop_b, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "accepted cross-loop IOCP listener creation failed");
    weventSetUserData(server, &accept_state);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && accept_state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop_b, 10);
    }
    require(accept_state.conn != NULL, "accepted cross-loop IOCP connection was not accepted");

    accepted_cross_loop_state_t state = {
        .loop_a = loop_a, .loop_b = loop_b, .target = accept_state.conn, .pool = env->buffer_pool};
    weventSetUserData(accept_state.conn, &state);
    wioSetCallBackWrite(accept_state.conn, acceptedCrossLoopWriteCallback);

    wevent_t event;
    memoryZero(&event, sizeof(event));
    event.loop     = loop_a;
    event.cb       = acceptedCrossLoopWriteEvent;
    event.userdata = &state;
    require(wloopPostEvent(loop_a, &event), "failed to post accepted cross-loop IOCP write");
    discard wloopProcessEvents(loop_a, 0);

    require(state.result == 1 && state.callbacks == 1, "accepted cross-loop IOCP callback did not run once");
    require(state.callback_saw_b && ! state.callback_saw_a,
            "accepted cross-loop IOCP callback inherited source-loop authority");
    require(state.outer_restored_a && ! state.outer_retained_b,
            "accepted cross-loop IOCP callback did not restore source-loop authority");

    char received = 0;
    require(recv(client, &received, 1, 0) == 1 && received == 'a',
            "accepted cross-loop IOCP write did not reach its peer");
    wloopDestroy(&loop_a);
    wloopDestroy(&loop_b);
    closesocket(client);
}

typedef struct cross_loop_close_state_s
{
    wloop_t       *loop_a;
    wloop_t       *loop_b;
    wio_t         *target;
    buffer_pool_t *pool;
    uint32_t       target_id;
    uint32_t       write_length;
    int            close_error;
    int            result;
    unsigned int   close_callbacks;
    bool           source_event_active;
    bool           close_ran_in_source_event;
    bool           close_had_normal_authority;
    bool           close_generation_matches;
} cross_loop_close_state_t;

static void crossLoopCloseCallback(wio_t *io)
{
    cross_loop_close_state_t *state = weventGetUserdata(io);
    state->close_callbacks++;
    state->close_ran_in_source_event = state->source_event_active;
    state->close_had_normal_authority =
        wloopCurrentThreadInNormalCallback(state->loop_a) || wloopCurrentThreadInNormalCallback(state->loop_b);
    state->close_generation_matches = wioGetID(io) == state->target_id;
    state->close_error              = wioGetError(io);
}

static int failDirectStreamSendForClose(wio_t *io, const char *data, int length)
{
    discard io;
    discard data;
    require(length > 0, "send-failure fixture requires a nonempty write");
    WSASetLastError(WSAECONNRESET);
    return SOCKET_ERROR;
}

typedef enum owner_failure_e
{
    kDirectError,
    kZeroSend,
    kAssociationError,
    kQueueRefusal,
    kSendSubmissionError
} owner_failure_t;

typedef struct owner_write_s
{
    wio_t          *io;
    owner_failure_t failure;
    int             fd;
    uint32_t        id;
    int             error;
    bool            returned;
    unsigned        closes;
} owner_write_t;

static int failOwnerSend(wio_t *io, const char *data, int length)
{
    owner_write_t *state = wioGetContext(io);
    if (state->failure == kDirectError)
        return failDirectStreamSendForClose(io, data, length);
    if (state->failure == kZeroSend)
        return 0;
    require(state->failure != kQueueRefusal, "over-budget write reached the direct send");
    // Block the direct send to exercise registration and overlapped submission.
    WSASetLastError(WSAEWOULDBLOCK);
    return SOCKET_ERROR;
}

static void ownerWriteClose(wio_t *io)
{
    owner_write_t *state = wioGetContext(io);
    require(! state->returned && state->closes++ == 0 && ! wloopCurrentThreadInNormalCallback(io->loop),
            "IOCP write failure did not notify its owner once inline under control authority");
    require(io == state->io && wioGetFD(io) == state->fd && wioGetID(io) == state->id &&
                io->loop->ios.ptr[state->fd] == io && wioGet(io->loop, state->fd) == NULL,
            "IOCP write failure lost terminal descriptor ownership");
    state->error = wioGetError(io);
    require(wioIsClosed(io) && ! io->active && wioGetIocpLiveRecords(io) == 0 && wioGetWriteBufSize(io) == 0 &&
                wioGetWriteCharge(io) == 0,
            "owner IOCP failure left successful output, interest or a native record");
    require(wioWrite(io, makeFilledBuffer(io->loop->bufpool, 'y', 1)) < 0 && wioRead(io) != 0 &&
                wioGetError(io) == state->error && wioGetFD(io) == state->fd && state->closes == 1,
            "late IOCP operation replaced the terminal error or triggered a nested close");
    wioClose(io);
}

static void failOwnerWrite(wevent_t *event)
{
    owner_write_t *state = weventGetUserdata(event);
    wio_t         *io    = state->io;
    require(wloopCurrentThreadInNormalCallback(io->loop) && currentThreadOwnsWorker(0),
            "IOCP failure did not run in its owning loop");
    int expected = WSAECONNRESET;
    switch (state->failure)
    {
    case kAssociationError:
        expected = ERROR_NOT_ENOUGH_MEMORY;
        wioIocpTestFailNextAssociation(expected);
        break;
    case kQueueRefusal:
        expected = WERR_OVER_LIMIT;
        break;
    case kSendSubmissionError:
        expected = WSAENETDOWN;
        wioIocpTestFailNextSend(expected);
        break;
    default:
        break;
    }
    // Allocation overhead puts a buffer with 16 MiB of capacity over the charge limit.
    sbuf_t *buf = state->failure == kQueueRefusal ? sbufCreate(MAX_WRITE_BUFSIZE)
                                                  : bufferpoolGetLargeBuffer(event->loop->bufpool);
    sbufAppendBytesInPlace(buf, "x", 1);
    wioIocpTestSetDirectStreamSendHook(failOwnerSend);
    int result = wioWrite(io, buf);
    wioIocpTestSetDirectStreamSendHook(NULL);
    state->returned = true;
    require(result == kWioWriteTerminal && state->error == expected && state->closes == 1 &&
                ! wioExists(event->loop, state->fd) && wloopCurrentThreadInNormalCallback(event->loop),
            "terminal IOCP write did not settle the socket and restore the caller's authority before returning");
}

static void testOwnerWriteFailure(env_t *env)
{
    wloop_t             *loop     = createRunningTestLoop(env, 0);
    direct_write_state_t accepted = {0};
    wio_t               *server   = wloopCreateTcpServer(loop, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "owner IOCP write failure listener setup failed");
    wioSetContext(server, &accepted);
    for (owner_failure_t mode = kDirectError; mode <= kSendSubmissionError; ++mode)
    {
        accepted.conn = NULL;
        SOCKET client = connectClient(boundPort(server));
        for (int i = 0; i < 200 && accepted.conn == NULL; ++i)
            wloopProcessEvents(loop, 10);
        require(accepted.conn != NULL, "owner IOCP write fixture never accepted a connection");
        owner_write_t state = {
            .io = accepted.conn, .failure = mode, .fd = wioGetFD(accepted.conn), .id = wioGetID(accepted.conn)};
        wioSetContext(state.io, &state);
        wioSetCallBackClose(state.io, ownerWriteClose);
        warmLargeBufferCache(env->buffer_pool);
        const uint32_t cached = largeBufferCacheCount(env->buffer_pool);
        wevent_t       event  = {.cb = failOwnerWrite, .userdata = &state};
        require(wloopPostEvent(loop, &event), "could not post the owner IOCP write");
        for (int i = 0; i < 200 && ! state.returned; ++i)
            wloopProcessEvents(loop, 10);
        require(state.returned && state.closes == 1 && ! wioExists(loop, state.fd) &&
                    largeBufferCacheCount(env->buffer_pool) == cached,
                "owner IOCP close did not settle once at wake return");
        closesocket(client);
    }
    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "owner IOCP failures left outstanding operations");
    wloopDestroy(&loop);
}

#ifdef WW_IOCP_TEST_TCP_ADAPTER
typedef enum adapter_failure_e
{
    kAdapterWriteError,
    kAdapterFinishError,
    kAdapterOverflow
} adapter_failure_mode_t;

typedef struct adapter_failure_s
{
    wio_t                 *io;
    int                    fd;
    unsigned               closes;
    adapter_failure_mode_t mode;
    bool                   submitted;
} adapter_failure_t;

static int sendAdapterPrefix(wio_t *io, const char *data, int length)
{
    require(length == 2 && data[0] == 'A', "unexpected direct send after the active write");
    return send(wioGetFD(io), data, 1, 0);
}

static void adapterFailureClose(wio_t *io)
{
    adapter_failure_t *state = wioGetContext(io);
    require(state->submitted && state->mode == kAdapterWriteError && state->closes++ == 0 &&
                wioGetFD(io) == state->fd && wioGetWriteCharge(io) == 0 && wioGetError(io) == WSAENETDOWN,
            "terminal adapter loss left a queued reservation or missed its socket");
    tcpAdapterDetach(io);
}

static void drainAdapterOnAccept(wio_t *io)
{
    adapter_failure_t *state = wioGetContext(io);
    buffer_pool_t     *pool  = io->loop->bufpool;
    state->io                = io;
    state->fd                = wioGetFD(io);
    wioSetCallBackClose(io, adapterFailureClose);
    sbuf_t      *buf    = makeFilledBuffer(pool, 'A', 2);
    const size_t charge = sbufGetQueueCharge(buf);
    wioIocpTestSetDirectStreamSendHook(sendAdapterPrefix);
    require(wioTryWriteTcp(io, buf) == 1 && io->iocp_send_active != NULL && io->iocp_send_active->sbuf == buf &&
                wioGetWriteCharge(io) == charge,
            "IOCP did not retain the original buffer during a partial write");
    require(wioTryWriteTcp(io, makeFilledBuffer(pool, 'B', 1)) == 0 &&
                wioTryWriteTcp(io, makeFilledBuffer(pool, 'C', 1)) == 0 && wioGetWriteBufSize(io) == 3 &&
                wioGetWriteCharge(io) == 3 * charge,
            "IOCP active and queued reservations diverged");
    wioIocpTestSetDirectStreamSendHook(NULL);
    if (state->mode == kAdapterOverflow)
    {
        require(wioTryWriteTcp(io, sbufCreate(MAX_WRITE_BUFSIZE)) == kWioWriteOverflow && wioGetWriteBufSize(io) == 1 &&
                    wioGetWriteCharge(io) == charge && write_queue_is_empty(&io->write_queue),
                "IOCP overflow kept later writes or discarded its native write");
    }
    else
    {
        // The active A is already posted. B will fail after A completes.
        wioIocpTestFailNextSend(WSAENETDOWN);
    }
    if (state->mode != kAdapterWriteError)
    {
        // Observe the final error and charge on a drain without a callback owner.
        wioRef(io);
        tcpAdapterDetach(io);
        wioCloseAfterDrain(io);
        require(wioIsOpened(io) && wioIsDraining(io), "drain did not preserve the active write");
    }
    state->submitted = true;
}

static void testAdapterWriteFailure(env_t *env, adapter_failure_mode_t mode)
{
    wloop_t          *loop   = createRunningTestLoop(env, 0);
    adapter_failure_t state  = {.mode = mode};
    wio_t            *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, drainAdapterOnAccept);
    require(server != NULL, "adapter failure listener setup failed");
    wioSetContext(server, &state);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && (! state.submitted || wioExists(loop, state.fd)); ++i)
        wloopProcessEvents(loop, 10);
    require(state.submitted && state.closes == (mode == kAdapterWriteError ? 1U : 0U) && ! wioExists(loop, state.fd),
            "failed IOCP adapter drain retained its descriptor or missed its owner");
    if (mode != kAdapterWriteError)
    {
        require(wioGetFD(state.io) == -1 && wioGetWriteCharge(state.io) == 0 &&
                    wioGetError(state.io) == (mode == kAdapterOverflow ? 0 : WSAENETDOWN),
                "detached IOCP adapter drain lost its error or retained a charge");
        wioUnref(state.io);
    }
    char byte;
    require(recv(client, &byte, 1, 0) == 1 && byte == 'A' && recv(client, &byte, 1, 0) == 1 && byte == 'A' &&
                recv(client, &byte, 1, 0) == 0,
            "IOCP adapter did not deliver exactly its successful prefix");
    closesocket(client);
    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "adapter failure retained native operations");
    wloopDestroy(&loop);
}
#endif

static void crossLoopCloseTestWriteEvent(wevent_t *event)
{
    cross_loop_close_state_t *state = weventGetUserdata(event);
    state->source_event_active      = true;
    if (state->write_length != 0)
        wioIocpTestSetDirectStreamSendHook(failDirectStreamSendForClose);
    state->result = wioWrite(state->target, makeFilledBuffer(state->pool, 'z', state->write_length));
    wioIocpTestSetDirectStreamSendHook(NULL);
    state->source_event_active = false;
}

static void testCrossLoopCloseSettlement(env_t *env, bool immediate_error)
{
    wloop_t *loop_a = createRunningTestLoop(env, 0);
    wloop_t *loop_b = createRunningTestLoop(env, 0);
    require(loop_a != NULL && loop_b != NULL, "cross-loop close IOCP fixture creation failed");

    direct_write_state_t accept_state = {0};
    wio_t               *server       = wloopCreateTcpServer(loop_b, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "cross-loop close IOCP listener creation failed");
    weventSetUserData(server, &accept_state);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && accept_state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop_b, 10);
    }
    require(accept_state.conn != NULL, "cross-loop close IOCP connection was not accepted");

    cross_loop_close_state_t state = {.loop_a       = loop_a,
                                      .loop_b       = loop_b,
                                      .target       = accept_state.conn,
                                      .pool         = env->buffer_pool,
                                      .target_id    = wioGetID(accept_state.conn),
                                      .write_length = immediate_error ? 1U : 0U};
    weventSetUserData(accept_state.conn, &state);
    wioSetCallBackClose(accept_state.conn, crossLoopCloseCallback);

    warmLargeBufferCache(env->buffer_pool);
    const uint32_t cached_before  = largeBufferCacheCount(env->buffer_pool);
    const int      control_before = event_queue_size(&loop_b->control_events);
    const uint32_t records_before = wioGetIocpLiveRecords(state.target);
    const int      fd             = wioGetFD(state.target);
    wevent_t       event;
    memoryZero(&event, sizeof(event));
    event.loop     = loop_a;
    event.cb       = crossLoopCloseTestWriteEvent;
    event.userdata = &state;
    require(wloopPostEvent(loop_a, &event), "failed to post cross-loop IOCP write");
    discard wloopProcessEvents(loop_a, 0);

    require(state.result == (immediate_error ? kWioWriteTerminal : 0),
            "cross-loop IOCP write returned the wrong result");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "cross-loop IOCP write did not settle its buffer once");

    if (immediate_error)
    {
        // Both loops have the same owning worker. Socket loss is synchronous.
        require(state.close_error == WSAECONNRESET && state.close_ran_in_source_event,
                "same-worker cross-loop failure missed immediate notification");
    }
    else
    {
        require(event_queue_size(&loop_b->control_events) == control_before &&
                    wioGetIocpLiveRecords(state.target) == records_before && state.target->iocp_send_active == NULL &&
                    wioGetWriteBufSize(state.target) == 0,
                "cross-loop empty write created close or native work");
        discard wloopProcessEvents(loop_b, 0);
        require(state.close_callbacks == 0 && wioIsOpened(state.target) && ! wioIsDraining(state.target),
                "cross-loop empty write closed its connection on the next target turn");
        require(wioClose(state.target) == 0, "explicit cross-loop empty-write cleanup failed");
    }
    require(state.close_callbacks == 1 && ! wioExists(loop_b, fd),
            "target loop did not settle the cross-loop IOCP close exactly once");
    require(! state.close_had_normal_authority, "cross-loop IOCP close callback inherited source normal authority");
    require(state.close_generation_matches, "cross-loop IOCP close ran on a reused WIO generation");

    wloopDestroy(&loop_a);
    wloopDestroy(&loop_b);
    closesocket(client);
}

typedef struct nested_cross_loop_close_state_s
{
    wloop_t       *loop_a;
    wloop_t       *loop_b;
    wio_t         *target;
    buffer_pool_t *pool;
    int            outer_result;
    int            nested_result;
    unsigned int   write_callbacks;
    unsigned int   close_callbacks;
    bool           source_event_active;
    bool           close_ran_in_source_event;
    bool           close_had_normal_authority;
} nested_cross_loop_close_state_t;

static void nestedCrossLoopCloseCallback(wio_t *io)
{
    nested_cross_loop_close_state_t *state = weventGetUserdata(io);
    state->close_callbacks++;
    state->close_ran_in_source_event = state->source_event_active;
    state->close_had_normal_authority =
        wloopCurrentThreadInNormalCallback(state->loop_a) || wloopCurrentThreadInNormalCallback(state->loop_b);
}

static void nestedCrossLoopWriteCallback(wio_t *io)
{
    nested_cross_loop_close_state_t *state = weventGetUserdata(io);
    state->write_callbacks++;
    require(wloopCurrentThreadInNormalCallback(state->loop_b) && ! wloopCurrentThreadInNormalCallback(state->loop_a),
            "nested IOCP write callback did not receive exact target-loop authority");
    wioIocpTestSetDirectStreamSendHook(failDirectStreamSendForClose);
    state->nested_result = wioWrite(io, makeFilledBuffer(state->pool, 'z', 1));
    wioIocpTestSetDirectStreamSendHook(NULL);
}

static void nestedCrossLoopOuterEvent(wevent_t *event)
{
    nested_cross_loop_close_state_t *state = weventGetUserdata(event);
    state->source_event_active             = true;
    state->outer_result                    = wioWrite(state->target, makeFilledBuffer(state->pool, 'n', 1));
    state->source_event_active             = false;
}

static void testNestedCrossLoopCloseUsesOwnerThread(env_t *env)
{
    wloop_t *loop_a = createRunningTestLoop(env, 0);
    testWorkerBindWID(1);
    wloop_t *loop_b = createRunningTestLoop(env, 1);
    require(loop_a != NULL && loop_b != NULL, "nested close IOCP fixture creation failed");

    direct_write_state_t accept_state = {0};
    wio_t               *server       = wloopCreateTcpServer(loop_b, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "nested close IOCP listener creation failed");
    weventSetUserData(server, &accept_state);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && accept_state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop_b, 10);
    }
    require(accept_state.conn != NULL, "nested close IOCP connection was not accepted");
    testWorkerBindWID(0);

    nested_cross_loop_close_state_t state = {
        .loop_a = loop_a, .loop_b = loop_b, .target = accept_state.conn, .pool = env->buffer_pool};
    weventSetUserData(accept_state.conn, &state);
    const int fd = wioGetFD(state.target);
    wioSetCallBackWrite(accept_state.conn, nestedCrossLoopWriteCallback);
    wioSetCallBackClose(accept_state.conn, nestedCrossLoopCloseCallback);

    wevent_t event;
    memoryZero(&event, sizeof(event));
    event.cb       = nestedCrossLoopOuterEvent;
    event.userdata = &state;
    require(wloopPostEvent(loop_a, &event), "failed to post nested cross-loop IOCP write");
    discard wloopProcessEvents(loop_a, 0);

    require(state.outer_result == 1 && state.write_callbacks == 1 && state.nested_result == -1 &&
                state.target->error == WSAECONNRESET,
            "nested cross-loop IOCP write did not reach send-failure close settlement");
    require(state.close_callbacks == 0 && wioIsOpened(state.target),
            "nested cross-loop IOCP close ran inline on the source worker");

    char received = 0;
    require(recv(client, &received, 1, 0) == 1 && received == 'n',
            "nested cross-loop IOCP fixture did not deliver its outer write");

    testWorkerBindWID(1);
    for (int i = 0; i < 200 && state.close_callbacks == 0; ++i)
    {
        wloopProcessEvents(loop_b, 10);
    }
    require(state.close_callbacks == 1 && ! wioExists(loop_b, fd),
            "target loop did not settle the nested cross-loop close exactly once");
    require(! state.close_ran_in_source_event && ! state.close_had_normal_authority,
            "nested cross-loop close callback retained source execution authority");

    wloopDestroy(&loop_b);
    testWorkerBindWID(0);
    wloopDestroy(&loop_a);
    closesocket(client);
}

// ---------------------------------------------------------------------------
// Test 1: IPv4 accept + echo round trip, then a clean baseline.
// ---------------------------------------------------------------------------

typedef struct echo_state_s
{
    int accepted;
    int closed;
} echo_state_t;

static void echoRead(wio_t *io, sbuf_t *buf)
{
    // read_cb owns buf; wioWrite consumes it (echoes it straight back). The
    // receive is auto-reposted by the backend because read stays enabled.
    wioWrite(io, buf);
}

static void echoConnClose(wio_t *io)
{
    echo_state_t *st = weventGetUserdata(io);
    if (st != NULL)
    {
        st->closed++;
    }
}

static void echoAccept(wio_t *connio)
{
    echo_state_t *st = weventGetUserdata(connio);
    require(st != NULL, "accepted io lost its inherited userdata");
    st->accepted++;
    wioSetCallBackRead(connio, echoRead);
    wioSetCallBackClose(connio, echoConnClose);
    wioRead(connio);
}

static void testEchoRoundTrip(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    echo_state_t st     = {0};
    wio_t       *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, echoAccept);
    require(server != NULL, "tcp server create failed");
    weventSetUserData(server, &st);

    require(wloopGetIocpPostedOperations(loop) >= 1, "listener posted no AcceptEx records");

    uint16_t port   = boundPort(server);
    SOCKET   client = connectClient(port);

    const char *msg = "hello-iocp";
    require(send(client, msg, (int) strlen(msg), 0) == (int) strlen(msg), "client send failed");

    // Pump the loop so AcceptEx -> WSARecv -> echo WSASend complete.
    char received[64] = {0};
    int  got          = -1;
    for (int i = 0; i < 200 && got <= 0; ++i)
    {
        wloopProcessEvents(loop, 10);
        got = recv(client, received, sizeof(received) - 1, 0);
        if (got == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT)
        {
            got = 0;
        }
    }
    require(got == (int) strlen(msg), "did not receive the echoed payload");
    received[got] = '\0';
    require(strcmp(received, msg) == 0, "echoed payload mismatched");
    require(st.accepted == 1, "accept callback did not run exactly once");

    // Close the client; the server sees EOF and closes the accepted connection.
    closesocket(client);
    for (int i = 0; i < 200 && st.closed == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.closed == 1, "server did not close the accepted connection on EOF");

    // Close the listener and drain its outstanding AcceptEx cancellations.
    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "live operations did not settle to the wake baseline");
    require(wloopGetIocpPostedOperations(loop) == kWakeOperationCount,
            "posted operations did not settle to the wake baseline");

    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 2: closing the listener from the first accept callback drains the rest.
// ---------------------------------------------------------------------------

typedef struct closer_state_s
{
    wio_t *server;
    int    accepted;
    int    closes;
} closer_state_t;

static void acceptClose(wio_t *io)
{
    closer_state_t *st = weventGetUserdata(io);
    require(wioIsClosed(io) && wioGetFD(io) >= 0 && ! wloopCurrentThreadInNormalCallback(io->loop),
            "AcceptEx close lost ownership or inherited normal callback authority");
    require((io == st->server) == (st->closes == 1), "AcceptEx close order changed");
    st->closes++;
}

static void closingAccept(wio_t *connio)
{
    closer_state_t *st = weventGetUserdata(connio);
    require(st != NULL, "accepted io lost its inherited userdata");
    st->accepted++;
    wioSetCallBackClose(connio, acceptClose);
    const int fd          = wioGetFD(connio);
    const int listener_fd = wioGetFD(st->server);
    wloop_t  *loop        = connio->loop;
    wioClose(connio);
    wioClose(st->server);
    require(st->closes == 2 && ! wioExists(loop, fd) && ! wioExists(loop, listener_fd),
            "AcceptEx callback retained a terminal descriptor");
}

static void testCloseListenerFromAccept(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    const size_t   baseline = masterpoolGetCheckedOut(env->wio_master);
    closer_state_t st     = {0};
    wio_t         *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, closingAccept);
    require(server != NULL, "tcp server create failed");
    st.server = server;
    weventSetUserData(server, &st);
    wioSetCallBackClose(server, acceptClose);

    uint16_t port   = boundPort(server);
    SOCKET   client = connectClient(port);
    SOCKET   other  = connectClient(port);
    // Queue two completions before one pending root. Closing from the first
    // must retire the second as well as operations still owned by Windows.
    for (unsigned attempt = 0; attempt < 200 && server->iocp_completed_head == server->iocp_completed_tail; ++attempt)
        require(iowatcherPollEvents(loop, 10) >= 0, "could not capture the AcceptEx completion batch");
    require(server->iocp_completed_head != server->iocp_completed_tail, "AcceptEx batch lacked its second completion");

    require(pumpUntilOnlyWakeOperationRemains(loop, 500),
            "closing the listener from accept_cb did not drain all AcceptEx records");
    require(st.accepted == 1 && st.closes == 2, "AcceptEx batch lost or duplicated a callback after listener close");
    require(masterpoolGetCheckedOut(env->wio_master) == baseline, "AcceptEx drain retained a closed WIO");

    closesocket(client);
    closesocket(other);
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 3: read closes its socket while dispatch still holds the completion.
// ---------------------------------------------------------------------------

typedef struct rclose_state_s
{
    int reads;
    int closed;
} rclose_state_t;

static void readThenClose(wio_t *io, sbuf_t *buf)
{
    rclose_state_t *st = weventGetUserdata(io);
    st->reads++;
    bufferpoolReuseBuffer(io->loop->bufpool, buf); // consume the buffer once
    wloop_t  *loop = io->loop;
    const int fd   = wioGetFD(io);
    wioClose(io);
    require(st->closed == 1 && ! wioExists(loop, fd), "read retained its socket after close");
}

static void readCloseConnClose(wio_t *io)
{
    rclose_state_t *st = weventGetUserdata(io);
    require(io->pending && wioGetIocpLiveRecords(io) == 1 && wioGetFD(io) >= 0 && wioIsClosed(io),
            "read close notification lost the dispatching receive");
    st->closed++;
}

static void readCloseAccept(wio_t *connio)
{
    (void) weventGetUserdata(connio);
    wioSetCallBackRead(connio, readThenClose);
    wioSetCallBackClose(connio, readCloseConnClose);
    wioRead(connio);
}

static void testReadCallbackCloses(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    rclose_state_t st     = {0};
    wio_t         *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, readCloseAccept);
    require(server != NULL, "tcp server create failed");
    weventSetUserData(server, &st);

    uint16_t    port   = boundPort(server);
    SOCKET      client = connectClient(port);
    const char *msg    = "x";
    require(send(client, msg, 1, 0) == 1, "client send failed");

    for (int i = 0; i < 200 && st.closed == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.reads == 1, "read callback did not run exactly once");
    require(st.closed == 1, "connection was not closed exactly once from read_cb");

    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "live operations did not drain after read-close");

    closesocket(client);
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 4: read-stop suppresses a receive that IOCP already dequeued, and a later
// read-start posts a fresh receive.
// ---------------------------------------------------------------------------

typedef struct read_stop_state_s
{
    wio_t *conn;
    int    reads;
    char   byte;
    bool   closed;
    bool   eof;
    bool   notified;
} read_stop_state_t;

static void readStopRead(wio_t *io, sbuf_t *buf)
{
    read_stop_state_t *st = weventGetUserdata(io);
    st->reads++;
    st->byte = *(const char *) sbufGetRawPtr(buf);
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    wioReadStop(io);
}

static void readStopAccept(wio_t *connio)
{
    read_stop_state_t *st = weventGetUserdata(connio);
    require(st->conn == NULL, "read-stop test accepted more than one connection");
    st->conn = connio;
    wioSetCallBackRead(connio, readStopRead);
    require(wioRead(connio) == 0, "failed to post read-stop test receive");
}

static void testReleaseReceiveWithoutClose(env_t *env, bool dequeue)
{
    wloop_t          *loop     = createRunningTestLoop(env, 0);
    const size_t      baseline = masterpoolGetCheckedOut(env->wio_master);
    read_stop_state_t st       = {0};
    wio_t            *server   = wloopCreateTcpServer(loop, "127.0.0.1", 0, readStopAccept);
    require(server != NULL, "release listener setup failed");
    weventSetUserData(server, &st);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
        wloopProcessEvents(loop, 10);
    require(st.conn != NULL && liveUncancelledReceives(st.conn) == 1, "release fixture lacks a posted receive");
    if (dequeue)
    {
        require(send(client, "a", 1, 0) == 1, "could not feed the released receive");
        for (int i = 0; i < 200 && ! st.conn->pending; ++i)
            require(iowatcherPollEvents(loop, 10) >= 0, "receive dequeue failed");
        require(st.conn->pending && st.conn->iocp_completed_head != NULL, "release did not cover pending dispatch");
    }

    const int fd = wioGetFD(st.conn);
    wioReleaseNoClose(st.conn);
    require(! wioExists(loop, fd), "live release retained the descriptor-table slot");
    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500) && wloopProcessEvents(loop, 0) >= 0 && st.reads == 0 &&
                masterpoolGetCheckedOut(env->wio_master) == baseline,
            "released receive invoked a callback or retained native or pending ownership");
    char byte;
    require(send(fd, "b", 1, 0) == 1 && recv(client, &byte, 1, 0) == 1 && byte == 'b',
            "release closed the externally retained socket");
    closesocket(fd);
    closesocket(client);
    wloopDestroy(&loop);
}

static void testReadStopAfterDequeue(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    read_stop_state_t st     = {0};
    wio_t            *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, readStopAccept);
    require(server != NULL, "tcp server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "read-stop test connection was not accepted");

    require(send(client, "a", 1, 0) == 1, "failed to send the suppressed receive");
    for (int i = 0; i < 200 && st.conn->iocp_completed_head == NULL; ++i)
    {
        require(iowatcherPollEvents(loop, 10) >= 0, "IOCP poll failed while dequeuing the stopped receive");
    }
    require(st.conn->iocp_completed_head != NULL, "receive completion was not dequeued for read-stop race");
    require(st.conn->pending, "dequeued receive was not linked into the generic pending list");

    // This is the exact poll-to-pending window in the finding: IOCP has removed
    // the record from the posted list, but its user callback has not run.
    require(wioReadStop(st.conn) == 0, "read-stop failed after dequeue");
    require(st.reads == 0, "read callback ran after read-stop");
    require(st.conn->iocp_completed_head == NULL, "stopped dequeued receive was stranded");
    require(wioGetIocpLiveRecords(st.conn) == 0, "stopped dequeued receive record was not retired");
    require(wioIsOpened(st.conn), "read-stop closed the connection");
    require(st.conn->pending, "read-stop released a still-linked generic pending node");

    require(wioReadStart(st.conn) == 0, "read restart failed");
    require(send(client, "b", 1, 0) == 1, "failed to send after read restart");
    for (int i = 0; i < 200 && st.conn->iocp_completed_head == NULL; ++i)
    {
        require(iowatcherPollEvents(loop, 10) >= 0, "IOCP poll failed after read restart");
    }
    require(st.conn->iocp_completed_head != NULL, "restarted receive completion was not dequeued");
    require(st.conn->pending, "restarted receive lost the existing pending-list reference");
    require(st.conn->pending_next != (wevent_t *) st.conn, "read restart created a self-linked pending node");

    for (int i = 0; i < 200 && st.reads == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.reads == 1 && st.byte == 'b', "restarted read did not receive the fresh payload");

    wioClose(st.conn);
    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "read-stop test operations did not drain");
    wloopDestroy(&loop);
}

static void pausedReadClosed(wio_t *io)
{
    read_stop_state_t *st = weventGetUserdata(io);
    require(! st->closed && wioGetIocpLiveRecords(io) == 0, "close retained a paused receive or notified twice");
    st->closed = true;
    st->eof    = wioHasReadEOF(io);
}

static void pauseAfterRead(wio_t *io, sbuf_t *buf)
{
    read_stop_state_t *st = weventGetUserdata(io);
    require(sbufGetLength(buf) == 1, "paused TCP read delivered an unexpected byte count");
    st->byte = *(const char *) sbufGetRawPtr(buf);
    ++st->reads;
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    wioPauseTcpRead(io);
}

static void pausedReadEOF(wio_t *io)
{
    read_stop_state_t *st = weventGetUserdata(io);
    require(! st->notified && ! st->closed && st->reads == 2 && st->byte == 'b' && wioHasReadEOF(io) &&
                io->read_eof_cb == NULL && io->iocp_held_recv == NULL && ! (wioGetEvents(io) & WW_READ) &&
                wioGetIocpLiveRecords(io) == 0 && wioIsOpened(io),
            "hooked EOF preceded the held bytes or retained a receive");
    st->notified = true;
}

typedef enum
{
    kResumePausedRead,
    kClosePausedRead,
    kWatchPausedEOF,
    kResumeHookedEOF,
    kWatchHookedEOF
} tcp_pause_case_t;

static void testTcpReadPause(env_t *env, tcp_pause_case_t mode)
{
    const bool        hooked = mode == kResumeHookedEOF || mode == kWatchHookedEOF;
    const bool        watch  = mode == kWatchPausedEOF || mode == kWatchHookedEOF;
    wloop_t          *loop   = createRunningTestLoop(env, 0);
    read_stop_state_t st     = {0};
    wio_t            *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, readStopAccept);
    require(server != NULL, "TCP Pause listener failed");
    weventSetUserData(server, &st);
    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
        wloopProcessEvents(loop, 10);
    require(st.conn != NULL, "TCP Pause connection failed");
    wioSetCallBackRead(st.conn, pauseAfterRead);
    wioSetCallBackClose(st.conn, pausedReadClosed);
    if (hooked)
        wioSetCallBackReadEOF(st.conn, pausedReadEOF);

    require(send(client, "a", 1, 0) == 1, "first TCP Pause send failed");
    for (int i = 0; i < 200 && st.conn->iocp_completed_head == NULL; ++i)
        require(iowatcherPollEvents(loop, 10) >= 0, "TCP Pause poll failed");
    require(st.conn->iocp_completed_head != NULL, "receive did not complete before TCP Pause");
    if (watch)
        require(wioPauseTcpReadWatchingEOF(st.conn) == 0, "could not watch a completed receive");
    else
        wioPauseTcpRead(st.conn);
    wloopProcessEvents(loop, 0);
    require(st.reads == 0 && wioGetIocpLiveRecords(st.conn) == 1 && st.conn->iocp_held_recv != NULL,
            "Pause failed to retain exactly one completed receive");

    if (mode != kClosePausedRead)
    {
        require(send(client, "b", 1, 0) == 1 && shutdown(client, SD_SEND) == 0, "TCP Pause tail/EOF failed");
        for (int n = 1; n <= 2; ++n)
        {
            require(wioRead(st.conn) == 0 && wioRead(st.conn) == 0, "TCP Resume failed");
            for (int i = 0; i < 200 && st.reads < n; ++i)
                wloopProcessEvents(loop, 10);
            require(st.reads == n && st.byte == "ab"[n - 1], "TCP Resume reordered or lost bytes");
            require(wioGetIocpLiveRecords(st.conn) == 0, "reposted a read after callback Pause");
        }

        if (watch)
        {
            // No receive is outstanding. The watch must arm one and report EOF without Resume.
            require(wioPauseTcpReadWatchingEOF(st.conn) == 0, "could not watch TCP EOF");
        }
        else
        {
            require(wioRead(st.conn) == 0, "could not post TCP EOF read");
            wioPauseTcpRead(st.conn);
            for (int i = 0; i < 200 && st.conn->iocp_held_recv == NULL; ++i)
                wloopProcessEvents(loop, 10);
            require(st.conn->iocp_held_recv != NULL && ! wioHasReadEOF(st.conn) && wioIsOpened(st.conn),
                    "TCP EOF was lost or delivered before Resume");
            require(wioRead(st.conn) == 0 && ! st.notified && ! st.closed && ! wioHasReadEOF(st.conn),
                    "resuming a held EOF failed or delivered it inline");
        }
        for (int i = 0; i < 200 && ! st.closed && ! st.notified; ++i)
            wloopProcessEvents(loop, 10);
        if (hooked)
        {
            require(st.notified && ! st.closed && wioRead(st.conn) != 0 && liveUncancelledReceives(st.conn) == 0 &&
                        wioGetIocpLiveRecords(st.conn) == 0,
                    "hooked EOF closed its WIO or permitted a new receive");
            wioClose(st.conn);
        }
        require(st.closed && st.eof && st.reads == 2, "TCP EOF was not delivered after both bytes");
    }
    else
    {
        wioClose(st.conn);
        require(st.reads == 0 && st.closed && ! st.eof, "closing retained a paused receive");
    }
    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "TCP Pause left live IOCP operations");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 5: An old pending entry or canceled native receive can outlive
// descriptor reuse. The final reference must release only the old WIO.
// ---------------------------------------------------------------------------

static wio_t *reuseSocketNumber(wloop_t *loop, const char *host, int fd, uint32_t previous_id)
{
    wio_t *candidates[512];
    size_t count  = 0;
    wio_t *reused = NULL;
    while (count < ARRAY_SIZE(candidates))
    {
        wio_t *candidate = wioCreateSocket(loop, host, 0, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
        require(candidate != NULL, "failed to create descriptor-reuse candidate");
        if (wioGetFD(candidate) == fd)
        {
            require(wioGetID(candidate) != previous_id, "descriptor reuse kept the stale WIO generation");
            reused = candidate;
            break;
        }
        candidates[count++] = candidate;
    }
    require(reused != NULL, "could not exercise numeric descriptor reuse");
    while (count != 0)
        wioClose(candidates[--count]);
    return reused;
}

typedef enum
{
    kPostedReceive,
    kPendingReceive,
    kSuppressedReceive
} receive_reuse_case_t;

static void testCloseAndDescriptorReuse(env_t *env, receive_reuse_case_t mode)
{
    wloop_t          *loop     = createRunningTestLoop(env, 0);
    const size_t      baseline = masterpoolGetCheckedOut(env->wio_master);
    read_stop_state_t st       = {0};
    wio_t            *io       = wloopCreateUdpServer(loop, "127.0.0.1", 0);
    require(io != NULL, "descriptor reuse listener failed");
    weventSetUserData(io, &st);
    wioSetCallBackRead(io, readStopRead);
    require(wioRead(io) == 0 && wioGetIocpLiveRecords(io) == 1, "descriptor reuse requires a posted receive");
    if (mode != kPostedReceive)
    {
        // Finish a real receive and retire its record. Only pending-list membership
        // protects the WIO after the descriptor closes in this case.
        SOCKET client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        require(client != INVALID_SOCKET, "descriptor reuse sender failed");
        struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(boundPort(io))};
        peer.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
        require(sendto(client, "x", 1, 0, (const struct sockaddr *) &peer, sizeof(peer)) == 1,
                "could not feed the pending receive");
        closesocket(client);
        for (int i = 0; i < 200 && ! io->pending; ++i)
            require(iowatcherPollEvents(loop, 10) >= 0, "receive dequeue failed");
        require(io->pending && wioReadStop(io) == 0 && wioGetIocpLiveRecords(io) == 0,
                "pending receive did not release its native record");
    }

    const int      fd = wioGetFD(io);
    const uint32_t id = wioGetID(io);
    wioClose(io);
    require(! wioExists(loop, fd) && masterpoolGetCheckedOut(env->wio_master) == baseline + 1,
            "close retained the descriptor or recycled a referenced WIO");
    wio_t *reused = reuseSocketNumber(loop, "127.0.0.1", fd, id);
    require(masterpoolGetCheckedOut(env->wio_master) == baseline + 2, "descriptor reuse overwrote a referenced WIO");
    if (mode == kSuppressedReceive)
        wloopQuiesceNormalWork(loop);
    else
        require(wloopProcessEvents(loop, 0) >= 0 && pumpUntilOnlyWakeOperationRemains(loop, 500),
                "descriptor reuse did not settle the old receive");
    require(loop->npendings == 0 && st.reads == 0 && loop->ios.ptr[fd] == reused && wioIsOpened(reused) &&
                masterpoolGetCheckedOut(env->wio_master) == baseline + 1,
            "late receive or pending release corrupted the new socket or leaked the old one");
    wioClose(reused);
    require(! wioExists(loop, fd) && masterpoolGetCheckedOut(env->wio_master) == baseline,
            "closing the reused descriptor retained ownership");
    wloopDestroy(&loop);
}

static void requireSocketDuringClose(int fd)
{
    int type = 0;
    int size = sizeof(type);
    require(getsockopt((SOCKET) fd, SOL_SOCKET, SO_TYPE, (char *) &type, &size) == 0 && type == SOCK_STREAM,
            "nested close released the outer callback's socket");
}

static void descriptorCloseCallback(wio_t *io)
{
    unsigned *closes = weventGetUserdata(io);
    const int fd     = wioGetFD(io);
    ++*closes;
    requireSocketDuringClose(fd);
    wioClose(io);
    wioClose(io);
    require(io->loop->ios.ptr[fd] == io, "nested close detached a descriptor before notification returned");
    wClose(io->loop, fd);
    requireSocketDuringClose(fd);
}

static void testDescriptorCloseOwnership(env_t *env)
{
    for (unsigned quiesce = 0; quiesce < 2; ++quiesce)
    {
        wloop_t *loop = createRunningTestLoop(env, 0);
        wio_t   *io   = wioCreateSocket(loop, "127.0.0.1", 0, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
        require(io != NULL, "descriptor-close socket creation failed");
        const int fd     = wioGetFD(io);
        unsigned  closes = 0;
        weventSetUserData(io, &closes);
        wioSetCallBackClose(io, descriptorCloseCallback);
        if (quiesce)
            wloopBeginQuiesce(loop);
        require(wioClose(io) == 0, "descriptor close failed");
        require(closes == 1, "nested close invoked the close callback more than once");
        int type = 0;
        int size = sizeof(type);
        require(getsockopt((SOCKET) fd, SOL_SOCKET, SO_TYPE, (char *) &type, &size) == SOCKET_ERROR &&
                    WSAGetLastError() == WSAENOTSOCK,
                "outer close did not release its socket");
        require(! wioExists(loop, fd), "completed close retained its descriptor-table entry");
        wloopDestroy(&loop);
    }
}

// ---------------------------------------------------------------------------
// Test 6: Immediately reuse a descriptor from inside its ConnectEx callback.
// The dispatching record and pending entry must stay with the old WIO.
// ---------------------------------------------------------------------------

typedef struct connect_close_state_s
{
    wloop_t    *loop;
    int         connected;
    int         closed;
    int         accepted;
    int         old_fd;
    uint32_t    old_id;
    const char *host;
    wio_t      *replacement;
} connect_close_state_t;

static void connectCloseAccept(wio_t *connio)
{
    connect_close_state_t *st = weventGetUserdata(connio);
    st->accepted++;
    wioClose(connio);
}

static void connectCloseNotify(wio_t *io)
{
    connect_close_state_t *st = weventGetUserdata(io);
    require(io->pending && wioGetIocpLiveRecords(io) == 1 && wioGetFD(io) == st->old_fd && wioGetID(io) == st->old_id &&
                wioGet(st->loop, st->old_fd) == NULL,
            "ConnectEx close notification lost the pending generation");
    st->closed++;
}

static void connectThenClose(wio_t *io)
{
    connect_close_state_t *st    = weventGetUserdata(io);
    st->old_fd                   = wioGetFD(io);
    st->old_id                   = wioGetID(io);
    st->connected++;

    wioClose(io);
    require(st->closed == 1 && ! wioExists(st->loop, st->old_fd), "ConnectEx callback retained a terminal descriptor");
    st->replacement = reuseSocketNumber(st->loop, st->host, st->old_fd, st->old_id);
}

static bool testConnectCloseFamily(env_t *env, const char *host, bool optional)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    connect_close_state_t st     = {.loop = loop, .host = host};
    wio_t                *server = wloopCreateTcpServer(loop, host, 0, connectCloseAccept);
    if (server == NULL && optional)
    {
        wloopDestroy(&loop);
        return false;
    }
    require(server != NULL, "ConnectEx test server create failed");
    weventSetUserData(server, &st);

    wio_t *client = wloopCreateTcpClient(loop, host, boundPort(server), connectThenClose, connectCloseNotify);
    require(client != NULL, "wioConnect/ConnectEx client create failed");
    weventSetUserData(client, &st);

    for (int i = 0; i < 500 && (st.connected == 0 || st.accepted == 0); ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.connected == 1, "ConnectEx callback did not run exactly once");
    require(st.closed == 1, "connect callback did not close exactly once");
    require(st.accepted == 1, "ConnectEx connection was not accepted exactly once");
    require(st.replacement != NULL && loop->ios.ptr[st.old_fd] == st.replacement && wioIsOpened(st.replacement) &&
                ! st.replacement->pending,
            "ConnectEx retirement changed the new connection");
    wioClose(st.replacement);
    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "ConnectEx test operations did not drain");
    wloopDestroy(&loop);
    return true;
}

static void testConnectCallbackCloseAndFamilies(env_t *env)
{
    require(testConnectCloseFamily(env, "127.0.0.1", false), "IPv4 ConnectEx test unexpectedly skipped");
    if (! testConnectCloseFamily(env, "::1", true))
    {
        printf("iocp_native_test: IPv6 loopback unavailable, skipping IPv6 ConnectEx case\n");
    }
}

// ---------------------------------------------------------------------------
// ConnectEx must accept a socket that a caller already bound to a source IP.
// ---------------------------------------------------------------------------

typedef struct prebound_connect_state_s
{
    wio_t *accepted_io;
    int    connected;
    int    closed;
    int    accepted;
    int    error;
    int    writes;
    wio_connect_failure_t connect_failure;
} prebound_connect_state_t;

static void preboundConnectAccept(wio_t *connio)
{
    prebound_connect_state_t *st = weventGetUserdata(connio);
    require(st->accepted_io == NULL, "pre-bound connect accepted more than one connection");
    st->accepted_io = connio;
    st->accepted++;
}

static void preboundConnectConnected(wio_t *io)
{
    prebound_connect_state_t *st = weventGetUserdata(io);
    st->connected++;
}

static void preboundConnectClosed(wio_t *io)
{
    prebound_connect_state_t *st = weventGetUserdata(io);
    require(wioIsClosed(io) && wioGetWriteCharge(io) == 0 && ! wioIsDraining(io),
            "closing ConnectEx retained queued output or its drain timer");
    st->error = wioGetError(io);
    st->connect_failure = wioGetConnectFailure(io);
    st->closed++;
}

typedef enum connecting_output_e
{
    kConnectDrain,
    kConnectCancel,
    kConnectFinish,
    kConnectOverflow,
    kConnectRefused,
    kConnectAborted,
    kConnectDeadline,
    kConnectWriteError
} connecting_output_t;

static void finishConnectedWrite(wio_t *io)
{
    prebound_connect_state_t *st = weventGetUserdata(io);
    ++st->writes;
    require(st->connected == 0 && wioIsConnected(io) && ! (wioGetEvents(io) & WW_READ) &&
                liveUncancelledReceives(io) == 0 && st->writes <= 3 &&
                wioGetWriteBufSize(io) == (size_t) (3 - st->writes),
            "pending ConnectEx read, announced Est or lost its write position");
    if (wioCheckWriteComplete(io))
        wioClose(io);
}

static void testConnectWithPreBoundSocket(env_t *env, connecting_output_t mode)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "pre-bound connect loop create failed");

    prebound_connect_state_t st     = {0};
    wio_t                   *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, preboundConnectAccept);
    require(server != NULL, "pre-bound connect server create failed");
    weventSetUserData(server, &st);

    SOCKET client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    require(client_socket != INVALID_SOCKET, "pre-bound connect socket() failed");

    struct sockaddr_in local;
    memoryZero(&local, sizeof(local));
    local.sin_family      = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(bind(client_socket, (struct sockaddr *) &local, sizeof(local)) == 0,
            "pre-bound connect source bind failed");

    wio_t *client = wioGet(loop, (int) client_socket);
    require(client != NULL, "pre-bound connect wioGet failed");

    struct sockaddr_in peer;
    memoryZero(&peer, sizeof(peer));
    peer.sin_family      = AF_INET;
    peer.sin_port        = htons(boundPort(server));
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    wioSetPeerAddr(client, (struct sockaddr *) &peer, sizeof(peer));
    wioSetCallBackConnect(client, preboundConnectConnected);
    wioSetCallBackClose(client, preboundConnectClosed);
    weventSetUserData(client, &st);

    require(wioConnect(client) == 0, "ConnectEx rejected an already-bound socket");

    sbuf_t      *a      = makeFilledBuffer(env->buffer_pool, 'A', 1);
    const size_t charge = sbufGetQueueCharge(a);
    require(wioTryWriteTcp(client, a) == 0 && wioWrite(client, makeFilledBuffer(env->buffer_pool, 'B', 1)) == 0 &&
                client->iocp_send_active == NULL && wioGetWriteBufSize(client) == 2 &&
                wioGetWriteCharge(client) == 2 * charge,
            "connecting IOCP output started early or lost its reservations");

    if (mode == kConnectWriteError)
        wioIocpTestFailNextSend(WSAENETDOWN);
    if (mode != kConnectDrain && mode != kConnectWriteError)
    {
        // Dequeue success before the owner can start the queued writes.
        for (int i = 0; i < 500 && client->iocp_completed_head == NULL; ++i)
            require(iowatcherPollEvents(loop, 10) >= 0, "could not dequeue ConnectEx");
        require(client->iocp_completed_head != NULL && ! wioIsConnected(client), "connect was not pending");
        if (mode == kConnectRefused || mode == kConnectAborted)
        {
            // Inject a failed completion at the ownership boundary. Keep
            // the real record, pending dispatch and queued output intact.
            woverlapped_t *record = client->iocp_completed_head;
            require(record->kind == WOVERLAPPED_CONNECT && record->error == 0, "missing ConnectEx completion");
            record->error = mode == kConnectRefused ? ERROR_CONNECTION_REFUSED : ERROR_OPERATION_ABORTED;
        }
        else if (mode == kConnectDeadline)
        {
            // Both the deadline and the native operation are waiting for dispatch.
            wtimerTestMakePendingOneShot(client->connect_timer);
        }
        else if (mode == kConnectFinish)
        {
            require(wioTryWriteTcp(client, makeFilledBuffer(env->buffer_pool, 'C', 1)) == 0 &&
                        client->iocp_send_active == NULL && wioGetWriteBufSize(client) == 3 &&
                        wioGetWriteCharge(client) == 3 * charge,
                    "lost final pending ConnectEx output");
            // A sealed adapter leaves the dial alive without starting reads or Est.
            wioSetCallBackConnect(client, NULL);
            wioSetCallBackWrite(client, finishConnectedWrite);
        }
        else
        {
            if (mode == kConnectOverflow)
            {
                sbuf_t *excess = sbufCreate(MAX_WRITE_BUFSIZE);
                require(wioTryWriteTcp(client, excess) == kWioWriteOverflow && wioGetWriteCharge(client) == 0,
                        "connecting storage overflow retained its suffix");
            }
            wioCloseAfterDrain(client);
            require(st.closed == 1 && ! wioExists(loop, (int) client_socket),
                    "canceling ConnectEx left a delayed drain");
        }
    }

    for (int i = 0; i < 500; ++i)
    {
        if (st.accepted && (st.closed || (mode == kConnectDrain && wioCheckWriteComplete(client))))
            break;
        wloopProcessEvents(loop, 10);
    }
    require(st.connected == (mode == kConnectDrain ? 1 : 0),
            "ConnectEx reported readiness after cancellation or error");
    require(st.accepted == 1, "pre-bound ConnectEx connection was not accepted exactly once");
    if (mode == kConnectDrain)
        require(! st.closed && wioGetWriteCharge(client) == 0, "ConnectEx left output charged after settlement");
    if (mode == kConnectWriteError)
        require(st.error == WSAENETDOWN, "ConnectEx lost its first write error");
    if (mode == kConnectRefused || mode == kConnectAborted)
        require(st.error == (mode == kConnectRefused ? ERROR_CONNECTION_REFUSED : ERROR_OPERATION_ABORTED),
                "ConnectEx lost its completion error");
    if (mode == kConnectFinish)
        require(st.closed == 1 && st.error == 0 && st.writes == 3,
                "pending ConnectEx Finish did not drain before close");
    char         wire[4];
    size_t received = 0;
    const size_t expected = mode == kConnectDrain ? 2 : mode == kConnectFinish ? 3 : 0;
    bool         eof      = false;
    for (int i = 0; i < 500 && received < sizeof(wire); ++i)
    {
        if (mode == kConnectDrain && received == expected)
            break;
        const int n = recv(wioGetFD(st.accepted_io), wire + received, (int) (sizeof(wire) - received), 0);
        if (n == 0)
        {
            eof = true;
            break;
        }
        if (n < 0)
        {
            require(WSAGetLastError() == WSAEWOULDBLOCK, "ConnectEx peer receive failed");
            wloopProcessEvents(loop, 1);
        }
        else
            received += (size_t) n;
    }
    require((mode != kConnectFinish || eof) && received == expected && memcmp(wire, "ABC", expected) == 0,
            "ConnectEx reordered bytes or sent canceled output");
    wioClose(st.accepted_io);
    if (! st.closed)
        wioClose(client);
    wioClose(server);
    require(st.closed == 1, "pre-bound ConnectEx client did not close exactly once");
    if (mode == kConnectDeadline)
        require(st.error == ETIMEDOUT && st.connect_failure == kWioConnectTimedOut,
                "pending completion overrode the expired ConnectEx deadline");
    else
        require(st.connect_failure == (mode == kConnectRefused ? kWioConnectFailed : kWioConnectFailureNone),
                "ConnectEx confused failed opening, cancellation or first write failure");
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "pre-bound ConnectEx operations did not drain");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Async DNS must poll c-ares sockets because native IOCP has no readiness event.
// ---------------------------------------------------------------------------

typedef struct asyncdns_test_state_s
{
    int    callbacks;
    int    status;
    size_t naddrs;
    bool   found_expected;
} asyncdns_test_state_t;

static void asyncdnsTestResolved(void *userdata, int status, const char *error, const dns_resolved_addr_t *addrs,
                                 size_t naddrs)
{
    discard error;

    asyncdns_test_state_t *st = userdata;
    st->callbacks++;
    st->status = status;
    st->naddrs = naddrs;

    for (size_t i = 0; i < naddrs; ++i)
    {
        if (addrs[i].family != AF_INET || addrs[i].addrlen < (socklen_t) sizeof(struct sockaddr_in))
        {
            continue;
        }

        const struct sockaddr_in *addr = (const struct sockaddr_in *) &addrs[i].addr;
        if (addr->sin_addr.s_addr == htonl(0x7F000002UL))
        {
            st->found_expected = true;
        }
    }
}

static size_t dnsQuestionEnd(const unsigned char *request, size_t request_len)
{
    require(request_len >= 12, "fake DNS server received a truncated header");

    size_t pos = 12;
    for (;;)
    {
        require(pos < request_len, "fake DNS server received a truncated name");
        unsigned int label_len = request[pos++];
        if (label_len == 0)
        {
            break;
        }
        require((label_len & 0xC0U) == 0, "fake DNS server received a compressed question name");
        require(label_len <= 63 && pos + label_len <= request_len, "fake DNS server received an invalid question name");
        pos += label_len;
    }

    require(pos + 4 <= request_len, "fake DNS server received a truncated question");
    return pos + 4;
}

static uint16_t fakeDnsReply(SOCKET server, const unsigned char *request, size_t request_len,
                             const struct sockaddr *peer, socklen_t peer_len, bool truncated)
{
    unsigned char response[512];
    size_t        response_len = dnsQuestionEnd(request, request_len);
    require(response_len + 16 <= sizeof(response), "fake DNS response exceeded its buffer");

    memoryCopy(response, request, response_len);
    response[2] = (unsigned char) (0x84U | (request[2] & 0x01U));
    if (truncated)
    {
        response[2] |= 0x02U;
    }
    response[3]  = 0x80;
    response[6]  = 0;
    response[7]  = 0;
    response[8]  = 0;
    response[9]  = 0;
    response[10] = 0;
    response[11] = 0;

    size_t   qtype_offset = response_len - 4;
    uint16_t qtype        = (uint16_t) (((uint16_t) request[qtype_offset] << 8U) | request[qtype_offset + 1]);
    if (qtype == 1 && ! truncated)
    {
        response[7]                  = 1;
        const unsigned char answer[] = {
            0xC0,
            0x0C, // compressed name: original question at offset 12
            0x00,
            0x01, // A
            0x00,
            0x01, // IN
            0x00,
            0x00,
            0x00,
            0x3C, // TTL 60
            0x00,
            0x04, // four-byte address
            0x7F,
            0x00,
            0x00,
            0x02, // 127.0.0.2
        };
        memoryCopy(response + response_len, answer, sizeof(answer));
        response_len += sizeof(answer);
    }
    else
    {
        require(qtype == 1 || qtype == 28, "fake DNS server received an unexpected query type");
    }

    require(sendto(server, (const char *) response, (int) response_len, 0, peer, peer_len) == (int) response_len,
            "fake DNS server failed to send a response");
    return qtype;
}

static void testAsyncDnsResolvesUnderIocp(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "async DNS loop create failed");

    SOCKET dns_server = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    require(dns_server != INVALID_SOCKET, "fake DNS server socket() failed");

    struct sockaddr_in server_addr;
    memoryZero(&server_addr, sizeof(server_addr));
    server_addr.sin_family      = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(bind(dns_server, (struct sockaddr *) &server_addr, sizeof(server_addr)) == 0,
            "fake DNS server bind failed");
    setSocketNonblocking(dns_server);

    socklen_t server_addr_len = sizeof(server_addr);
    require(getsockname(dns_server, (struct sockaddr *) &server_addr, &server_addr_len) == 0,
            "fake DNS server getsockname failed");

    char servers_csv[64];
    char lookups[] = "b";
    require(snprintf(servers_csv, sizeof(servers_csv), "127.0.0.1:%u", (unsigned int) ntohs(server_addr.sin_port)) > 0,
            "fake DNS server address formatting failed");

    asyncdns_options_t options;
    asyncdnsOptionsSetDefaults(&options);
    options.servers_csv = servers_csv;
    options.lookups     = lookups;
    options.timeout_ms  = 200;
    options.tries       = 1;

    dns_resolver_t resolver;
    require(asyncdnsInit(&resolver, loop, &options) == ARES_SUCCESS, "async DNS resolver init failed");

    asyncdns_test_state_t st = {0};
    require(asyncdnsResolve(&resolver, "test.invalid.", NULL, SOCK_STREAM, asyncdnsTestResolved, &st) == ARES_SUCCESS,
            "async DNS resolve submission failed");
    require(resolver.timer != NULL && ((const wtimeout_t *) resolver.timer)->timeout <= 20U,
            "async DNS IOCP polling timer exceeds 20 ms");
    require(resolver.watches != NULL, "async DNS query created no c-ares watches");
    const uint64_t        first_due   = resolver.timer->next_timeout;
    const uint64_t        saved_now   = loop->cur_hrtime;
    asyncdns_test_state_t synchronous = {0};
    for (unsigned i = 0; i < 8; ++i)
    {
        /* Cached/numeric submissions still refresh the pending native poll.
         * Model arrivals more frequent than its 20 ms interval, including an
         * already-due timer, without depending on scheduler timing. */
        loop->cur_hrtime += 5000;
        require(asyncdnsResolve(&resolver, "127.0.0.1", NULL, SOCK_STREAM, asyncdnsTestResolved, &synchronous) ==
                    ARES_SUCCESS,
                "concurrent numeric DNS submission failed");
        require(resolver.timer != NULL && resolver.timer->next_timeout == first_due,
                "new lookups postponed native DNS readiness polling");
    }
    loop->cur_hrtime = saved_now;
    for (dns_watch_t *watch = resolver.watches; watch != NULL; watch = watch->next)
    {
        require(watch->io == NULL, "async DNS created a readiness wio under native IOCP");
    }

    int a_queries    = 0;
    int aaaa_queries = 0;
    for (int attempt = 0; attempt < 5000 && st.callbacks == 0; ++attempt)
    {
        wloopProcessEvents(loop, 1);

        for (;;)
        {
            unsigned char           request[512];
            struct sockaddr_storage peer;
            socklen_t               peer_len = sizeof(peer);
            int                     nread =
                recvfrom(dns_server, (char *) request, sizeof(request), 0, (struct sockaddr *) &peer, &peer_len);
            if (nread == SOCKET_ERROR)
            {
                require(WSAGetLastError() == WSAEWOULDBLOCK, "fake DNS server recvfrom failed");
                break;
            }

            uint16_t qtype =
                fakeDnsReply(dns_server, request, (size_t) nread, (const struct sockaddr *) &peer, peer_len, false);
            if (qtype == 1)
            {
                a_queries++;
            }
            else
            {
                aaaa_queries++;
            }
        }
    }

    require(st.callbacks == 1, "async DNS callback did not run exactly once");
    require(st.status == ARES_SUCCESS, "async DNS callback did not report success");
    require(st.naddrs == 1, "async DNS callback returned an unexpected address count");
    require(st.found_expected, "async DNS callback did not return 127.0.0.2");
    require(a_queries >= 1, "fake DNS server received no A query");
    require(aaaa_queries >= 1, "fake DNS server received no AAAA query");

    asyncdnsCleanup(&resolver);
    closesocket(dns_server);
    wloopDestroy(&loop);
}

typedef struct pending_dns_socket_state_s
{
    int tcp_sockets;
    int tcp_send_attempts;
} pending_dns_socket_state_t;

static int socketType(SOCKET fd)
{
    int type     = 0;
    int type_len = sizeof(type);
    require(getsockopt(fd, SOL_SOCKET, SO_TYPE, (char *) &type, &type_len) == 0,
            "pending DNS socket getsockopt failed");
    return type;
}

static ares_socket_t pendingDnsSocket(int domain, int type, int protocol, void *userdata)
{
    pending_dns_socket_state_t *st = userdata;
    SOCKET                      fd = socket(domain, type, protocol);
    if (fd == INVALID_SOCKET)
    {
        return ARES_SOCKET_BAD;
    }
    setSocketNonblocking(fd);

    if (type == SOCK_STREAM)
    {
        // A quiet listening socket is neither writable nor exceptional. Returning
        // WSAEWOULDBLOCK from connect below makes c-ares treat this descriptor as
        // a deterministic, indefinitely pending TCP connect.
        struct sockaddr_in addr;
        memoryZero(&addr, sizeof(addr));
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 || listen(fd, 1) != 0)
        {
            int error = WSAGetLastError();
            closesocket(fd);
            WSASetLastError(error);
            return ARES_SOCKET_BAD;
        }
        st->tcp_sockets++;
    }

    return fd;
}

static int pendingDnsClose(ares_socket_t fd, void *userdata)
{
    discard userdata;
    return closesocket(fd);
}

static int pendingDnsSetSocketOption(ares_socket_t fd, ares_socket_opt_t option, const void *value,
                                     ares_socklen_t value_size, void *userdata)
{
    discard value_size;
    discard userdata;
    switch (option)
    {
    case ARES_SOCKET_OPT_SENDBUF_SIZE:
        return setsockopt(fd, SOL_SOCKET, SO_SNDBUF, value, sizeof(int));
    case ARES_SOCKET_OPT_RECVBUF_SIZE:
        return setsockopt(fd, SOL_SOCKET, SO_RCVBUF, value, sizeof(int));
    default:
        WSASetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }
}

static int pendingDnsConnect(ares_socket_t fd, const struct sockaddr *address, ares_socklen_t address_len,
                             unsigned int flags, void *userdata)
{
    discard flags;
    discard userdata;
    if (socketType(fd) == SOCK_STREAM)
    {
        WSASetLastError(WSAEWOULDBLOCK);
        return SOCKET_ERROR;
    }
    return connect(fd, address, address_len);
}

static ares_ssize_t pendingDnsRecvfrom(ares_socket_t fd, void *buffer, size_t length, int flags,
                                       struct sockaddr *address, ares_socklen_t *address_len, void *userdata)
{
    discard userdata;
    require(length <= INT_MAX, "pending DNS receive length exceeded Winsock limit");
    return recvfrom(fd, buffer, (int) length, flags, address, address_len);
}

static ares_ssize_t pendingDnsSendto(ares_socket_t fd, const void *buffer, size_t length, int flags,
                                     const struct sockaddr *address, ares_socklen_t address_len, void *userdata)
{
    pending_dns_socket_state_t *st = userdata;
    require(length <= INT_MAX, "pending DNS send length exceeded Winsock limit");
    if (socketType(fd) == SOCK_STREAM)
    {
        st->tcp_send_attempts++;
    }
    if (address != NULL)
    {
        return sendto(fd, buffer, (int) length, flags, address, address_len);
    }
    return send(fd, buffer, (int) length, flags);
}

static const struct ares_socket_functions_ex kPendingDnsSocketFunctions = {
    .version     = 1,
    .flags       = ARES_SOCKFUNC_FLAG_NONBLOCKING,
    .asocket     = pendingDnsSocket,
    .aclose      = pendingDnsClose,
    .asetsockopt = pendingDnsSetSocketOption,
    .aconnect    = pendingDnsConnect,
    .arecvfrom   = pendingDnsRecvfrom,
    .asendto     = pendingDnsSendto,
};

static bool socketHasNoConnectCompletion(SOCKET fd)
{
    fd_set writefds;
    fd_set exceptfds;
    FD_ZERO(&writefds);
    FD_ZERO(&exceptfds);
    FD_SET(fd, &writefds);
    FD_SET(fd, &exceptfds);

    struct timeval immediate = {.tv_sec = 0, .tv_usec = 0};
    int            ready     = select(0, NULL, &writefds, &exceptfds, &immediate);
    require(ready != SOCKET_ERROR, "select on pending DNS socket failed");
    return ready == 0;
}

static void closeSocketArray(SOCKET *sockets, size_t count)
{
    for (size_t i = 0; i < count; ++i)
    {
        if (sockets[i] != INVALID_SOCKET)
        {
            closesocket(sockets[i]);
            sockets[i] = INVALID_SOCKET;
        }
    }
}

static size_t socketSetUnionCount(const fd_set *readfds, const fd_set *writefds, const fd_set *exceptfds)
{
    SOCKET        first_socket = INVALID_SOCKET;
    size_t        nsockets     = 0;
    const fd_set *sets[]       = {readfds, writefds, exceptfds};

    for (size_t set_index = 0; set_index < ARRAY_SIZE(sets); ++set_index)
    {
        const fd_set *set = sets[set_index];
        if (set == NULL)
        {
            continue;
        }

        for (u_int fd_index = 0; fd_index < set->fd_count; ++fd_index)
        {
            const SOCKET fd = set->fd_array[fd_index];
            if (nsockets == 0)
            {
                first_socket = fd;
                nsockets     = 1;
            }
            else if (fd != first_socket)
            {
                return 2;
            }
        }
    }

    return nsockets;
}

static int WSAAPI providerRestrictedSelect(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds,
                                           struct timeval *timeout)
{
    if (socketSetUnionCount(readfds, writefds, exceptfds) > 1)
    {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }
    return select(nfds, readfds, writefds, exceptfds, timeout);
}

static void testAsyncDnsTcpConnectWaitsForReadiness(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "TCP async DNS loop create failed");

    SOCKET udp_server = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    require(udp_server != INVALID_SOCKET, "truncated fake DNS server socket() failed");
    struct sockaddr_in server_addr;
    memoryZero(&server_addr, sizeof(server_addr));
    server_addr.sin_family      = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(bind(udp_server, (struct sockaddr *) &server_addr, sizeof(server_addr)) == 0,
            "truncated fake DNS server bind failed");
    setSocketNonblocking(udp_server);

    socklen_t server_addr_len = sizeof(server_addr);
    require(getsockname(udp_server, (struct sockaddr *) &server_addr, &server_addr_len) == 0,
            "truncated fake DNS server getsockname failed");

    char servers_csv[64];
    char lookups[] = "b";
    require(snprintf(servers_csv, sizeof(servers_csv), "127.0.0.1:%u", (unsigned int) ntohs(server_addr.sin_port)) > 0,
            "TCP fake DNS server address formatting failed");

    asyncdns_options_t options;
    asyncdnsOptionsSetDefaults(&options);
    options.servers_csv    = servers_csv;
    options.lookups        = lookups;
    options.timeout_ms     = 2000;
    options.max_timeout_ms = 2000;
    options.tries          = 1;

    dns_resolver_t resolver;
    require(asyncdnsInit(&resolver, loop, &options) == ARES_SUCCESS, "TCP async DNS resolver init failed");

    pending_dns_socket_state_t socket_state = {0};
    require(ares_set_socket_functions_ex(resolver.channel, &kPendingDnsSocketFunctions, &socket_state) == ARES_SUCCESS,
            "installing pending DNS socket functions failed");

    asyncdns_test_state_t st = {0};
    require(asyncdnsResolve(&resolver, "tcp.test.invalid.", NULL, SOCK_STREAM, asyncdnsTestResolved, &st) ==
                ARES_SUCCESS,
            "TCP async DNS resolve submission failed");

    int       truncated_replies = 0;
    bool      saw_pending_tcp   = false;
    ULONGLONG deadline          = GetTickCount64() + 300U;
    while (GetTickCount64() < deadline && st.callbacks == 0)
    {
        wloopProcessEvents(loop, 1);

        for (;;)
        {
            unsigned char           request[512];
            struct sockaddr_storage peer;
            socklen_t               peer_len = sizeof(peer);
            int                     nread =
                recvfrom(udp_server, (char *) request, sizeof(request), 0, (struct sockaddr *) &peer, &peer_len);
            if (nread == SOCKET_ERROR)
            {
                require(WSAGetLastError() == WSAEWOULDBLOCK, "truncated fake DNS server recvfrom failed");
                break;
            }

            discard fakeDnsReply(udp_server, request, (size_t) nread, (const struct sockaddr *) &peer, peer_len, true);
            truncated_replies++;
        }

        for (dns_watch_t *watch = resolver.watches; watch != NULL && ! saw_pending_tcp; watch = watch->next)
        {
            if (socketType(watch->fd) == SOCK_STREAM)
            {
                require(socketHasNoConnectCompletion(watch->fd),
                        "TCP DNS regression socket unexpectedly reported connect completion");
                saw_pending_tcp = true;
            }
        }
    }

    require(truncated_replies >= 1, "fake DNS server received no query to truncate");
    require(socket_state.tcp_sockets >= 1, "truncated DNS response created no TCP socket");
    require(saw_pending_tcp, "truncated DNS response did not create a pending TCP watch");
    // Reporting mere WRITE interest as readiness makes c-ares flush into the
    // synthetic pending socket and fail long before this deadline.
    require(socket_state.tcp_send_attempts == 0, "TCP DNS wrote before the connect became ready");
    require(st.callbacks == 0, "TCP DNS connect was torn down while the connect was still pending");

    asyncdnsCleanup(&resolver);
    closesocket(udp_server);
    wloopDestroy(&loop);
}

#define DNS_WATCH_TEST_COUNT (FD_SETSIZE + 1U)

static void testAsyncDnsPollsEveryWatchedSocket(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "many-watch async DNS loop create failed");

    asyncdns_options_t options;
    asyncdnsOptionsSetDefaults(&options);

    dns_resolver_t resolver;
    require(asyncdnsInit(&resolver, loop, &options) == ARES_SUCCESS, "many-watch async DNS resolver init failed");

    SOCKET sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    require(sender != INVALID_SOCKET, "many-watch sender socket() failed");

    SOCKET receivers[DNS_WATCH_TEST_COUNT];
    for (size_t i = 0; i < DNS_WATCH_TEST_COUNT; ++i)
    {
        receivers[i] = INVALID_SOCKET;
    }

    for (size_t i = 0; i < DNS_WATCH_TEST_COUNT; ++i)
    {
        receivers[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        require(receivers[i] != INVALID_SOCKET, "many-watch receiver socket() failed");

        struct sockaddr_in addr;
        memoryZero(&addr, sizeof(addr));
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(bind(receivers[i], (struct sockaddr *) &addr, sizeof(addr)) == 0, "many-watch receiver bind failed");

        socklen_t addr_len = sizeof(addr);
        require(getsockname(receivers[i], (struct sockaddr *) &addr, &addr_len) == 0,
                "many-watch receiver getsockname failed");

        const char byte = 'R';
        require(sendto(sender, &byte, 1, 0, (const struct sockaddr *) &addr, addr_len) == 1,
                "many-watch sender sendto failed");

        dns_watch_t *watch = memoryAllocate(sizeof(*watch));
        require(watch != NULL, "many-watch allocation failed");
        *watch = (dns_watch_t) {
            .fd       = receivers[i],
            .io       = NULL,
            .events   = WW_READ,
            .resolver = &resolver,
            .next     = resolver.watches,
        };
        resolver.watches = watch;
    }

    // Model the Winsock provider restriction deterministically: any select()
    // containing more than one distinct socket fails. Singleton polling must
    // still observe every ready watch.
    asyncdnsTestSetSelectCallback(providerRestrictedSelect);
    const size_t nready = asyncdnsTestPollWatchedFds(&resolver);
    asyncdnsTestSetSelectCallback(NULL);
    require(resolver.poll_capacity >= DNS_WATCH_TEST_COUNT, "async DNS readiness snapshot still has a fixed ceiling");
    require(nready == DNS_WATCH_TEST_COUNT, "async DNS readiness probe skipped a watched socket");

    for (size_t i = 0; i < DNS_WATCH_TEST_COUNT; ++i)
    {
        bool found = false;
        for (size_t j = 0; j < nready; ++j)
        {
            if (resolver.poll_events[j].fd == receivers[i] &&
                (resolver.poll_events[j].events & ARES_FD_EVENT_READ) != 0)
            {
                found = true;
                break;
            }
        }
        require(found, "async DNS readiness probe skipped a watched socket");
    }

    asyncdnsCleanup(&resolver);
    closeSocketArray(receivers, DNS_WATCH_TEST_COUNT);
    closesocket(sender);
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 7: force the TCP send into WSASend, enqueue more writes from write_cb,
// and require the entire serialized stream to arrive.
// ---------------------------------------------------------------------------

#define SEND_TEST_CHUNK_SIZE         8192U
#define SEND_TEST_FOLLOWUPS          8
#define SEND_TEST_BACKPRESSURE_BYTES (4U * 1024U * 1024U)

typedef struct send_queue_state_s
{
    buffer_pool_t *pool;
    wio_t         *conn;
    size_t         initial_bytes;
    size_t         expected_bytes;
    int            write_callbacks;
    bool           followups_enqueued;
} send_queue_state_t;

static void sendQueueWrite(wio_t *io)
{
    send_queue_state_t *st = weventGetUserdata(io);
    st->write_callbacks++;
    if (st->followups_enqueued)
    {
        return;
    }

    st->followups_enqueued = true;
    for (int i = 0; i < SEND_TEST_FOLLOWUPS; ++i)
    {
        int nwrite = wioWrite(io, makeFilledBuffer(st->pool, 'B', SEND_TEST_CHUNK_SIZE));
        require(nwrite >= 0, "write callback failed to enqueue a follow-up send");
        st->expected_bytes += SEND_TEST_CHUNK_SIZE;
    }
}

static void sendQueueAccept(wio_t *connio)
{
    send_queue_state_t *st = weventGetUserdata(connio);
    require(st->conn == NULL, "send-queue test accepted more than one connection");
    st->conn = connio;

    int send_buffer_size = 1024;
    require(setsockopt(
                wioGetFD(connio), SOL_SOCKET, SO_SNDBUF, (const char *) &send_buffer_size, sizeof(send_buffer_size)) ==
                0,
            "failed to reduce the server send buffer");
}

static size_t forceQueuedSend(wio_t *conn, buffer_pool_t *pool, char value, size_t minimum_pending)
{
    size_t expected_bytes = 0;
    for (int i = 0; i < 4096; ++i)
    {
        int nwrite = wioWrite(conn, makeFilledBuffer(pool, value, SEND_TEST_CHUNK_SIZE));
        require(nwrite >= 0, "failed while forcing queued IOCP send");
        expected_bytes += SEND_TEST_CHUNK_SIZE;
        if (conn->iocp_send_active != NULL && ! write_queue_is_empty(&conn->write_queue) &&
            wioGetWriteBufSize(conn) >= minimum_pending)
        {
            break;
        }
    }
    require(conn->iocp_send_active != NULL, "test did not force the TCP path into WSASend");
    require(! write_queue_is_empty(&conn->write_queue), "test did not leave a buffer behind the active WSASend");
    require(wioGetWriteBufSize(conn) >= minimum_pending, "test did not create enough pending send backpressure");
    return expected_bytes;
}

static void testPartialSendPublishesBeforeStopRequest(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "partial-send admission loop create failed");

    direct_write_state_t state  = {0};
    wio_t               *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "partial-send admission server create failed");
    weventSetUserData(server, &state);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(state.conn != NULL, "partial-send admission connection was not accepted");

    int send_buffer_size = 1024;
    require(
        setsockopt(
            wioGetFD(state.conn), SOL_SOCKET, SO_SNDBUF, (const char *) &send_buffer_size, sizeof(send_buffer_size)) ==
            0,
        "failed to reduce the partial-send socket buffer");
    wioSetCallBackClose(state.conn, directWriteCloseCallback);

    warmLargeBufferCache(env->buffer_pool);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    wioIocpTestSetAfterDirectSendHook(requestStopAfterSendPublication);
    for (int i = 0; i < 4096 && ! wloopQuiesceRequested(loop); ++i)
    {
        require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 'p', SEND_TEST_CHUNK_SIZE)) >= 0,
                "failed while forcing a partial direct send");
    }
    wioIocpTestSetAfterDirectSendHook(NULL);

    require(wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop) && state.conn->iocp_send_active != NULL,
            "the partial send request did not preserve owner admission and native publication");
    require(wioGetWriteBufSize(state.conn) > 0, "partial send did not publish its remaining byte accounting");
    require(largeBufferCacheCount(env->buffer_pool) + 1U == cached_before &&
                wioGetWriteCharge(state.conn) == sbufGetQueueCharge(state.conn->iocp_send_active->sbuf),
            "partial-send publication did not retain the original buffer and charge");

    const size_t pending_before = wioGetWriteBufSize(state.conn);
    wloopBeginQuiesce(loop);
    require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 'r', 1)) == -1,
            "a write was admitted after the partial-send boundary closed");
    require(wioGetWriteBufSize(state.conn) == pending_before && state.close_callbacks == 0 && wioIsOpened(state.conn),
            "rejected post-boundary write mutated or closed the active send");
    require(largeBufferCacheCount(env->buffer_pool) + 1U == cached_before,
            "rejected post-boundary write did not settle its buffer exactly once");

    wloopDestroy(&loop);
    closesocket(client);
}

static unsigned __stdcall requestStopDuringPartialSend(void *arg)
{
    direct_write_state_t *state = arg;
    if (WaitForSingleObject(state->start_closure, 5000) != WAIT_OBJECT_0)
    {
        return 2;
    }
    return wloopRequestQuiesce(state->loop) ? 0 : 1;
}

static int sendPrefixThenWaitForRequest(wio_t *io, const char *data, int length)
{
    direct_write_state_t *state = weventGetUserdata(io);
    require(length == 4, "partial-send fixture did not receive its full payload");
    const int written = send(wioGetFD(io), data, 1, 0);
    require(written == 1, "partial-send fixture did not send its one-byte prefix");
    state->hook_calls++;

    require(SetEvent(state->start_closure), "failed to release the admission closer");
    require(WaitForSingleObject(state->closer, 5000) == WAIT_OBJECT_0,
            "admission closure waited for publication of an admitted partial send");
    DWORD close_result = 1;
    require(GetExitCodeThread(state->closer, &close_result) && close_result == 0,
            "the admission closer did not publish and wake the stop request");
    require(wloopQuiesceRequested(io->loop) && ! wloopIsQuiescing(io->loop) && io->iocp_send_active == NULL &&
                wioGetWriteBufSize(io) == 4 && wioGetWriteCharge(io) > 4,
            "the stop request changed the in-progress reservation before partial-send publication");
    return written;
}

static void testPartialSendPublishesAfterStopRequest(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);

    direct_write_state_t state  = {.loop = loop};
    wio_t               *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "partial-send race server create failed");
    weventSetUserData(server, &state);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(state.conn != NULL, "partial-send race connection was not accepted");
    wioSetCallBackWrite(state.conn, directWriteCallback);
    wioSetCallBackClose(state.conn, directWriteCloseCallback);

    state.start_closure = CreateEventW(NULL, FALSE, FALSE, NULL);
    require(state.start_closure != NULL, "failed to create the partial-send rendezvous");
    state.closer = (HANDLE) _beginthreadex(NULL, 0, requestStopDuringPartialSend, &state, 0, NULL);
    require(state.closer != NULL, "failed to start the partial-send admission closer");

    warmLargeBufferCache(env->buffer_pool);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    const uint32_t posted_before = wloopGetIocpPostedOperations(loop);
    const uint32_t live_before   = wloopGetIocpLiveOperations(loop);
    sbuf_t        *buf           = makeFilledBuffer(env->buffer_pool, 'a', 4);
    memoryCopy(sbufGetMutablePtr(buf), "abcd", 4);

    wioIocpTestSetDirectStreamSendHook(sendPrefixThenWaitForRequest);
    const int written = wioWrite(state.conn, buf);
    wioIocpTestSetDirectStreamSendHook(NULL);
    CloseHandle(state.closer);
    CloseHandle(state.start_closure);

    require(written == 1 && state.hook_calls == 1, "the admitted send did not preserve its one-byte result");
    const woverlapped_t *record = state.conn->iocp_send_active;
    require(record != NULL && record->kind == WOVERLAPPED_SEND && record->posted && record->buf.len == 3 &&
                memcmp(record->buf.buf, "bcd", 3) == 0,
            "the admitted send did not post the exact remainder after stop");
    require(wioGetWriteBufSize(state.conn) == 3 && write_queue_is_empty(&state.conn->write_queue) &&
                (state.conn->events & WW_WRITE) != 0 && wioGetIocpLiveRecords(state.conn) == 1 &&
                wloopGetIocpPostedOperations(loop) == posted_before + 1 &&
                wloopGetIocpLiveOperations(loop) == live_before + 1,
            "the post-stop native submission was missing watcher or record accounting");
    require(largeBufferCacheCount(env->buffer_pool) + 1U == cached_before && state.write_callbacks == 1 &&
                state.close_callbacks == 0 && record->sbuf == buf &&
                wioGetWriteCharge(state.conn) == record->send_charge,
            "partial send lost its original allocation or admitted callback");

    wloopQuiesceNormalWork(loop);
    // Observe the canceled send's reservation through the last completion.
    wioRef(state.conn);
    require(wioClose(state.conn) == 0 && state.close_callbacks == 1 && wioGetIocpLiveRecords(state.conn) == 1 &&
                record->cancel_reason == WOVERLAPPED_CANCEL_CLOSE &&
                wioGetWriteCharge(state.conn) == record->send_charge,
            "owner close did not retain the admitted native record and charge for canceled completion");
    for (int i = 0; i < 200 && wioGetIocpLiveRecords(state.conn) != 0; ++i)
    {
        require(iowatcherPollEvents(loop, 10) >= 0, "poll failed while retiring the admitted send");
    }
    require(wioGetIocpLiveRecords(state.conn) == 0 && state.conn->iocp_send_active == NULL &&
                wioGetWriteBufSize(state.conn) == 0 && wioGetWriteCharge(state.conn) == 0 &&
                state.write_callbacks == 1 && state.close_callbacks == 1 &&
                largeBufferCacheCount(env->buffer_pool) == cached_before,
            "completion did not retire the admitted send exactly once without a callback");
    wioUnref(state.conn);

    wloopDestroy(&loop);
    closesocket(client);
}

static void testClosedAdmissionRejectsExistingActiveQueue(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "active-queue admission loop create failed");

    send_queue_state_t state  = {.pool = env->buffer_pool};
    wio_t             *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, sendQueueAccept);
    require(server != NULL, "active-queue admission server create failed");
    weventSetUserData(server, &state);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && state.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(state.conn != NULL, "active-queue admission connection was not accepted");

    discard        forceQueuedSend(state.conn, env->buffer_pool, 'q', 2U * SEND_TEST_CHUNK_SIZE);
    woverlapped_t *active_before    = state.conn->iocp_send_active;
    const isize_t  queue_before     = write_queue_size(&state.conn->write_queue);
    const size_t   write_buf_before = wioGetWriteBufSize(state.conn);
    require(wloopRequestQuiesce(loop), "failed to request active-queue quiescence");
    wloopBeginQuiesce(loop);

    sbuf_t        *rejected          = makeFilledBuffer(env->buffer_pool, 'x', 1);
    const uint32_t cached_after_take = largeBufferCacheCount(env->buffer_pool);
    require(wioWrite(state.conn, rejected) == -1, "closed admission accepted an existing-active-send write");
    require(state.conn->iocp_send_active == active_before &&
                write_queue_size(&state.conn->write_queue) == queue_before &&
                wioGetWriteBufSize(state.conn) == write_buf_before && wioIsOpened(state.conn),
            "rejected existing-active-send write mutated the serialized queue");
    require(largeBufferCacheCount(env->buffer_pool) == cached_after_take + 1U,
            "rejected existing-active-send write did not recycle its buffer once");

    wloopDestroy(&loop);
    closesocket(client);
}

static void testEmptyStreamWrite(env_t *env, bool queued)
{
    wloop_t             *loop   = createRunningTestLoop(env, 0);
    direct_write_state_t state  = {0};
    wio_t               *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, directWriteAccept);
    require(server != NULL, "empty-write server creation failed");
    weventSetUserData(server, &state);
    SOCKET client = connectClient(boundPort(server));
    for (unsigned i = 0; i < 200 && state.conn == NULL; ++i)
        wloopProcessEvents(loop, 10);
    require(state.conn != NULL, "empty-write connection was not accepted");
    int send_buffer_size = 1024;
    require(
        setsockopt(
            wioGetFD(state.conn), SOL_SOCKET, SO_SNDBUF, (const char *) &send_buffer_size, sizeof(send_buffer_size)) ==
            0,
        "empty-write send-buffer setup failed");

    warmLargeBufferCache(env->buffer_pool);
    const uint32_t cached_before_output = largeBufferCacheCount(env->buffer_pool);
    const size_t   prefix_size =
        queued ? forceQueuedSend(state.conn, env->buffer_pool, 'A', 2U * SEND_TEST_CHUNK_SIZE) : 0;
    wioSetCallBackWrite(state.conn, directWriteCallback);
    wioSetCallBackClose(state.conn, directWriteCloseCallback);
    const uint32_t cached_before_empty = largeBufferCacheCount(env->buffer_pool);
    const uint32_t bytes_before        = wioGetWriteBufSize(state.conn);
    const isize_t  queue_before        = write_queue_size(&state.conn->write_queue);
    const int      control_before      = event_queue_size(&loop->control_events);
    const size_t   records_before      = wioGetIocpLiveRecords(state.conn);
    woverlapped_t *active_before       = state.conn->iocp_send_active;
    require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 'Z', 0)) == 0,
            "accepted empty TCP write did not return zero");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before_empty,
            "accepted empty TCP write did not recycle its buffer exactly once");
    require(wioIsOpened(state.conn) && ! wioIsDraining(state.conn) && state.close_callbacks == 0 &&
                state.write_callbacks == 0 && event_queue_size(&loop->control_events) == control_before &&
                wioGetIocpLiveRecords(state.conn) == records_before && state.conn->iocp_send_active == active_before &&
                wioGetWriteBufSize(state.conn) == bytes_before &&
                write_queue_size(&state.conn->write_queue) == queue_before,
            "empty TCP write changed output, callbacks, native records, or close state");

    require(wioWrite(state.conn, makeFilledBuffer(env->buffer_pool, 'B', 1)) >= 0,
            "connection did not accept data after its empty write");
    setSocketNonblocking(client);
    size_t received_size = 0;
    char   received[16384];
    for (unsigned attempt = 0;
         attempt < 20000 && (received_size < prefix_size + 1U || wioGetWriteBufSize(state.conn) != 0 ||
                             state.conn->iocp_send_active != NULL);
         ++attempt)
    {
        wloopProcessEvents(loop, 1);
        for (;;)
        {
            const int nread = recv(client, received, sizeof(received), 0);
            if (nread > 0)
            {
                require(received_size + (size_t) nread <= prefix_size + 1U, "empty write added stream bytes");
                for (int i = 0; i < nread; ++i)
                    require(received[i] == (received_size + (size_t) i < prefix_size ? 'A' : 'B'),
                            "empty write disturbed the queued stream order");
                received_size += (size_t) nread;
                continue;
            }
            require(nread < 0 && WSAGetLastError() == WSAEWOULDBLOCK,
                    "empty TCP write closed its connection or failed receive");
            break;
        }
    }
    require(received_size == prefix_size + 1U && wioGetWriteBufSize(state.conn) == 0 &&
                state.conn->iocp_send_active == NULL && write_queue_is_empty(&state.conn->write_queue),
            "empty-write test did not settle older and later output");
    require(wioIsOpened(state.conn) && ! wioIsDraining(state.conn) && state.close_callbacks == 0 &&
                state.write_callbacks != 0,
            "empty TCP write closed the connection after output drained");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before_output,
            "empty-write stream did not restore its buffer-pool balance");
    wioClose(state.conn);
    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "empty-write operation records did not drain");
    require(state.close_callbacks == 1, "explicit empty-write cleanup did not close once");
    wloopDestroy(&loop);
}

static void testSerializedSendQueue(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    send_queue_state_t st     = {.pool = env->buffer_pool};
    wio_t             *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, sendQueueAccept);
    require(server != NULL, "send-queue server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "send-queue test connection was not accepted");

    // Do not read yet. Repeated full-size writes and a tiny SO_SNDBUF force the
    // first active overlapped send without relying on the small echo fast path.
    for (int i = 0; i < 4096 && st.conn->iocp_send_active == NULL; ++i)
    {
        int nwrite = wioWrite(st.conn, makeFilledBuffer(env->buffer_pool, 'A', SEND_TEST_CHUNK_SIZE));
        require(nwrite >= 0, "failed while forcing an overlapped send");
        st.initial_bytes += SEND_TEST_CHUNK_SIZE;
    }
    require(st.conn->iocp_send_active != NULL, "test did not force the TCP path into WSASend");
    st.expected_bytes = st.initial_bytes;
    wioSetCallBackWrite(st.conn, sendQueueWrite);
    setSocketNonblocking(client);

    size_t received_bytes = 0;
    char   received[16384];
    for (int attempt = 0; attempt < 20000 && (! st.followups_enqueued || received_bytes < st.expected_bytes ||
                                              wioGetWriteBufSize(st.conn) != 0);
         ++attempt)
    {
        wloopProcessEvents(loop, 1);
        for (;;)
        {
            int nread = recv(client, received, sizeof(received), 0);
            if (nread > 0)
            {
                for (int i = 0; i < nread; ++i)
                {
                    char expected = received_bytes + (size_t) i < st.initial_bytes ? 'A' : 'B';
                    require(received[i] == expected, "serialized send stream was reordered or corrupted");
                }
                received_bytes += (size_t) nread;
                continue;
            }
            if (nread == 0)
            {
                require(false, "send-queue peer closed before the stream completed");
            }
            int err = WSAGetLastError();
            require(err == WSAEWOULDBLOCK, "unexpected recv error in send-queue test");
            break;
        }
    }

    require(st.followups_enqueued, "overlapped send completion did not invoke write_cb");
    require(st.write_callbacks >= 1, "send completion callback did not run");
    require(received_bytes == st.expected_bytes, "queued send data was lost");
    require(wioGetWriteBufSize(st.conn) == 0, "serialized send queue did not drain");
    require(st.conn->iocp_send_active == NULL, "active send record survived queue drain");
    require((wioGetEvents(st.conn) & WW_WRITE) == 0, "write interest remained after the send queue drained");

    wioClose(st.conn);
    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "send-queue test operations did not drain");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 8: graceful close drains active/queued sends and accepts callback writes
// while the deferral is armed.
// ---------------------------------------------------------------------------

typedef struct close_drain_state_s
{
    buffer_pool_t *pool;
    wio_t         *conn;
    size_t         initial_bytes;
    size_t         expected_bytes;
    int            write_callbacks;
    int            closes;
    int            error;
    bool           followup_enqueued;
    unsigned       eof_calls;
    bool           eof_first;
    bool           defer_followup;
    uint32_t       connection_id;
} close_drain_state_t;

static void closeDrainWrite(wio_t *io)
{
    close_drain_state_t *st = weventGetUserdata(io);
    st->write_callbacks++;
    if (st->followup_enqueued)
    {
        return;
    }

    require(wioIsDraining(io), "close-drain write callback did not run during an armed deferral");
    st->followup_enqueued = true;
    for (int i = 0; i < SEND_TEST_FOLLOWUPS; ++i)
    {
        int nwrite = wioWrite(io, makeFilledBuffer(st->pool, 'B', SEND_TEST_CHUNK_SIZE));
        require(nwrite >= 0, "close-drain write callback failed to extend the deferred send stream");
        st->expected_bytes += SEND_TEST_CHUNK_SIZE;
    }
}

static void closeDrainClose(wio_t *io)
{
    close_drain_state_t *st = weventGetUserdata(io);
    require(wioIsClosed(io) && ! wioIsDraining(io) && write_queue_is_empty(&io->write_queue) &&
                wioGetWriteBufSize(io) == 0,
            "closing socket retained its drain timer or pending output");
    st->error = wioGetError(io);
    st->closes++;
}

static void closeDrainAccept(wio_t *connio)
{
    close_drain_state_t *st = weventGetUserdata(connio);
    require(st->conn == NULL, "close-drain test accepted more than one connection");
    st->conn = connio;
    wioSetCallBackClose(connio, closeDrainClose);

    int send_buffer_size = 1024;
    require(setsockopt(
                wioGetFD(connio), SOL_SOCKET, SO_SNDBUF, (const char *) &send_buffer_size, sizeof(send_buffer_size)) ==
                0,
            "failed to reduce the close-drain send buffer");
}

static void testCloseDrainsWriteQueue(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "close-drain loop create failed");

    close_drain_state_t st     = {.pool = env->buffer_pool};
    wio_t              *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, closeDrainAccept);
    require(server != NULL, "close-drain server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "close-drain connection was not accepted");

    require(wioRead(st.conn) == 0 && shutdown(client, SD_SEND) == 0, "failed to request close-drain peer EOF");
    for (int i = 0; i < 200 && st.conn->iocp_completed_head == NULL; ++i)
    {
        require(iowatcherPollEvents(loop, 10) >= 0, "failed to dequeue close-drain peer EOF");
    }
    require(st.conn->iocp_completed_head != NULL, "peer EOF was not ready before close-drain setup");

    st.initial_bytes  = forceQueuedSend(st.conn, env->buffer_pool, 'A', SEND_TEST_CHUNK_SIZE);
    st.expected_bytes = st.initial_bytes;
    wioSetCallBackWrite(st.conn, closeDrainWrite);
    const int fd = wioGetFD(st.conn);
    wioCloseAfterDrain(st.conn);
    require(st.closes == 0 && wioIsDraining(st.conn) && wioIsOpened(st.conn),
            "queued graceful close failed to arm the drain");
    require(! write_queue_is_empty(&st.conn->write_queue), "queued graceful close discarded the software write queue");

    require(wloopProcessEvents(loop, 0) >= 0 && st.closes == 0 && wioHasReadEOF(st.conn) && wioIsOpened(st.conn),
            "peer EOF interrupted an active graceful drain");

    setSocketNonblocking(client);
    size_t received_bytes = 0;
    char   received[16384];
    for (int attempt = 0;
         attempt < 20000 && (! st.followup_enqueued || received_bytes < st.expected_bytes || st.closes == 0);
         ++attempt)
    {
        wloopProcessEvents(loop, 1);
        for (;;)
        {
            int nread = recv(client, received, sizeof(received), 0);
            if (nread > 0)
            {
                for (int i = 0; i < nread; ++i)
                {
                    char expected = received_bytes + (size_t) i < st.initial_bytes ? 'A' : 'B';
                    require(received[i] == expected, "graceful close reordered or corrupted callback-extended bytes");
                }
                received_bytes += (size_t) nread;
                require(received_bytes <= st.expected_bytes, "graceful close delivered more bytes than were written");
                continue;
            }
            if (nread == 0)
            {
                require(received_bytes == st.expected_bytes, "peer closed before the graceful send stream drained");
                break;
            }
            int err = WSAGetLastError();
            require(err == WSAEWOULDBLOCK ||
                        (received_bytes == st.expected_bytes && (err == WSAECONNRESET || err == WSAESHUTDOWN)),
                    "unexpected recv error while draining the graceful close");
            break;
        }
    }

    require(st.followup_enqueued, "write callback did not extend the armed graceful-close deferral");
    require(st.write_callbacks >= 1, "graceful-close send completion did not invoke write_cb");
    require(received_bytes == st.expected_bytes, "graceful close lost queued or callback-enqueued data");
    require(st.closes == 1, "graceful close callback did not run exactly once after drain");
    require(st.error == 0 && ! wioExists(loop, fd), "graceful close did not release its socket cleanly");

    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "close-drain operations did not return to baseline");
    wloopDestroy(&loop);
}

static int deferDirectSend(wio_t *io, const char *data, int length)
{
    const close_drain_state_t *st = weventGetUserdata(io);
    require(length == 1 && *data == (st->followup_enqueued ? 'B' : 'A'), "unexpected direct IOCP data");
    WSASetLastError(WSAEWOULDBLOCK);
    return SOCKET_ERROR;
}

static void attachedReadEOF(wio_t *io)
{
    close_drain_state_t *st = weventGetUserdata(io);
    require(st->eof_calls++ == 0 && st->write_callbacks == ! st->eof_first && wioIsOpened(io) && wioHasReadEOF(io) &&
                ! wioIsDraining(io) && ! (wioGetEvents(io) & WW_READ) && ! st->followup_enqueued &&
                io->read_eof_cb == NULL && wioGetWriteBufSize(io) == (size_t) st->eof_first,
            "IOCP EOF lost its socket or changed completion order");
}

static void attachedSendComplete(wio_t *io)
{
    close_drain_state_t *st = weventGetUserdata(io);
    require(st->write_callbacks++ == 0 && st->eof_calls == st->eof_first && wioCheckWriteComplete(io) &&
                wioGetWriteCharge(io) == 0 && ! st->followup_enqueued,
            "IOCP write completion overtook EOF or received the next write early");
    wioSetCallBackWrite(io, NULL);
}

static void sendAfterIOCPBatch(wevent_t *event)
{
    close_drain_state_t *st = weventGetUserdata(event);
    require(! st->closes && ! st->followup_enqueued && st->write_callbacks == 1 && st->eof_calls == 1 &&
                wioGetID(st->conn) == st->connection_id && wioGetIocpLiveRecords(st->conn) == 0 &&
                wioGetWriteCharge(st->conn) == 0 && wioHasReadEOF(st->conn) && ! wioIsDraining(st->conn),
            "IOCP altered the empty attached socket between turns");
    st->followup_enqueued = true;
    sbuf_t      *buf      = makeFilledBuffer(st->pool, 'B', 1);
    const size_t charge   = sbufGetQueueCharge(buf);
    if (st->defer_followup)
        wioIocpTestSetDirectStreamSendHook(deferDirectSend);
    const int written = wioTryWriteTcp(st->conn, buf);
    wioIocpTestSetDirectStreamSendHook(NULL);
    require(written >= 0, "clean EOF refused output waiting outside WIO");
    if (st->defer_followup)
    {
        require(written == 0 && st->conn->iocp_send_active != NULL && wioGetWriteBufSize(st->conn) == 1 &&
                    wioGetWriteCharge(st->conn) == charge && liveUncancelledReceives(st->conn) == 0 &&
                    wioTryStartCloseDrain(st->conn),
                "IOCP failed to hand off the final native send after EOF");
        return;
    }
    wioCloseAfterDrain(st->conn);
}

static void testAttachedWriteOnEOF(env_t *env, bool eof_first, bool defer_followup)
{
    wloop_t            *loop     = createRunningTestLoop(env, 0);
    const size_t        baseline = masterpoolGetCheckedOut(env->wio_master);
    close_drain_state_t st       = {.pool = env->buffer_pool, .eof_first = eof_first, .defer_followup = defer_followup};
    wio_t              *server   = wloopCreateTcpServer(loop, "127.0.0.1", 0, closeDrainAccept);
    require(server != NULL, "attached EOF server create failed");
    weventSetUserData(server, &st);
    SOCKET peer = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
        wloopProcessEvents(loop, 10);
    require(st.conn != NULL, "attached EOF connection was not accepted");
    st.connection_id = wioGetID(st.conn);
    wioSetCallBackReadEOF(st.conn, attachedReadEOF);
    wioSetCallBackWrite(st.conn, attachedSendComplete);
    require(wioRead(st.conn) == 0, "failed to arm IOCP EOF receive");

    for (unsigned step = 0; step < 2; ++step)
    {
        if ((step == 0) == eof_first)
            require(shutdown(peer, SD_SEND) == 0, "failed to send IOCP EOF");
        else
        {
            wioIocpTestSetDirectStreamSendHook(deferDirectSend);
            require(wioTryWriteTcp(st.conn, makeFilledBuffer(env->buffer_pool, 'A', 1)) == 0 &&
                        st.conn->iocp_send_active != NULL,
                    "IOCP send did not enter the native queue");
            wioIocpTestSetDirectStreamSendHook(NULL);
        }
        // Dequeue both real completions in the selected order before dispatch.
        for (int i = 0; i < 200 && (st.conn->iocp_completed_head == NULL ||
                                    (step && st.conn->iocp_completed_head == st.conn->iocp_completed_tail));
             ++i)
            require(iowatcherPollEvents(loop, 10) >= 0, "failed to dequeue IOCP EOF batch");
        require(st.conn->iocp_completed_head != NULL &&
                    (! step || st.conn->iocp_completed_head != st.conn->iocp_completed_tail),
                "missing IOCP EOF batch record");
    }

    const woverlapped_t *first = st.conn->iocp_completed_head;
    const woverlapped_t *last  = st.conn->iocp_completed_tail;
    require(st.conn->pending && first->completed_next == last && last->completed_next == NULL &&
                first->kind == (eof_first ? WOVERLAPPED_RECV : WOVERLAPPED_SEND) &&
                last->kind == (eof_first ? WOVERLAPPED_SEND : WOVERLAPPED_RECV) && first->error == 0 &&
                last->error == 0 && first->bytes == (DWORD) ! eof_first && last->bytes == (DWORD) eof_first &&
                ! st.eof_calls && ! st.write_callbacks && st.conn->iocp_send_active != NULL &&
                wioGetWriteBufSize(st.conn) == 1,
            "IOCP fixture did not capture one native send and one clean EOF before dispatch");
    require(wloopProcessEvents(loop, 0) >= 0 && st.closes == 0 && st.eof_calls == 1 && st.write_callbacks == 1 &&
                ! st.followup_enqueued && st.conn->iocp_send_active == NULL && ! wioGetWriteCharge(st.conn) &&
                wioGetIocpLiveRecords(st.conn) == 0 && wioRead(st.conn) != 0 && wioGetEvents(st.conn) == 0 &&
                liveUncancelledReceives(st.conn) == 0,
            "IOCP EOF closed the write gap or posted another receive");
    wevent_t followup = {.cb = sendAfterIOCPBatch, .userdata = &st};
    require(wloopPostEvent(loop, &followup), "failed to post the ordered follow-up");
    for (int i = 0; i < 200 && ! st.closes; ++i)
        wloopProcessEvents(loop, 10);
    require(st.followup_enqueued && st.closes == 1 && st.error == 0, "IOCP final write failed to settle");
    char wire[3];
    int  total = 0;
    for (;;)
    {
        const int n = recv(peer, wire + total, (int) sizeof(wire) - total, 0);
        require(n >= 0 && total + n <= 2, "IOCP duplicate output or failure before EOF");
        if (n == 0)
            break;
        total += n;
    }
    require(total == 2 && memcmp(wire, "AB", 2) == 0, "EOF lost the second IOCP write");
    wioClose(server);
    closesocket(peer);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500) && wloopProcessEvents(loop, 0) >= 0 &&
                masterpoolGetCheckedOut(env->wio_master) == baseline,
            "IOCP attached EOF operations or references did not settle");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 9: an unread peer eventually forces a deferred close through its timer.
// ---------------------------------------------------------------------------

static void testCloseTimeoutForcesClose(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "close-timeout loop create failed");

    close_drain_state_t st     = {0};
    wio_t              *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, closeDrainAccept);
    require(server != NULL, "close-timeout server create failed");
    weventSetUserData(server, &st);

    SOCKET client              = connectClient(boundPort(server));
    int    receive_buffer_size = 1024;
    require(setsockopt(
                client, SOL_SOCKET, SO_RCVBUF, (const char *) &receive_buffer_size, sizeof(receive_buffer_size)) == 0,
            "failed to reduce the close-timeout receive buffer");
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "close-timeout connection was not accepted");

    (void) forceQueuedSend(st.conn, env->buffer_pool, 'T', SEND_TEST_BACKPRESSURE_BYTES);
    wioSetCloseTimeout(st.conn, 200);
    const int fd = wioGetFD(st.conn);
    wioCloseAfterDrain(st.conn);
    require(st.closes == 0 && wioIsDraining(st.conn) && wioIsOpened(st.conn),
            "close-timeout path did not start a graceful drain");

    for (int i = 0; i < 500 && st.closes == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.closes == 1, "close timeout did not force the deferred close");
    require(st.error == ETIMEDOUT && ! wioExists(loop, fd), "close timeout lost its error or retained the socket");

    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "close-timeout operations did not return to baseline");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 10: hard close deletes every armed per-io timer before callback/reuse.
// ---------------------------------------------------------------------------

typedef struct timer_close_state_s
{
    wio_t *conn;
    int    closes;
    int    heartbeats;
} timer_close_state_t;

static void timerClose(wio_t *io)
{
    timer_close_state_t *st = weventGetUserdata(io);
    require(io->connect_timer == NULL && io->close_timer == NULL && io->read_timer == NULL && io->write_timer == NULL &&
                io->keepalive_timer == NULL && io->heartbeat_timer == NULL,
            "hard close left a per-io timer armed");
    require(! io->connected, "hard close did not clear connected before its callback");
    st->closes++;
}

static void timerHeartbeat(wio_t *io)
{
    timer_close_state_t *st = weventGetUserdata(io);
    st->heartbeats++;
}

static void timerCloseAccept(wio_t *connio)
{
    timer_close_state_t *st = weventGetUserdata(connio);
    require(st->conn == NULL, "timer-close test accepted more than one connection");
    st->conn = connio;
    wioSetCallBackClose(connio, timerClose);
}

static void testCloseDeletesTimers(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "timer-close loop create failed");

    timer_close_state_t st     = {0};
    wio_t              *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, timerCloseAccept);
    require(server != NULL, "timer-close server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "timer-close connection was not accepted");

    wioSetReadTimeout(st.conn, 50);
    wiosSetWriteTimeout(st.conn, 60);
    wioSetKeepaliveTimeout(st.conn, 70);
    wioSetHeartBeat(st.conn, 80, timerHeartbeat);
    wioSetCloseTimeout(st.conn, 90);
    require(st.conn->read_timer != NULL, "read timeout did not arm a timer");
    require(st.conn->write_timer != NULL, "write timeout did not arm a timer");
    require(st.conn->keepalive_timer != NULL, "keepalive timeout did not arm a timer");
    require(st.conn->heartbeat_timer != NULL, "heartbeat interval did not arm a timer");

    // Accepted sockets currently do not set this flag, so make the close-callback
    // state transition explicit and cover the stale-connected IOCP regression.
    st.conn->connected = 1;
    require(wioClose(st.conn) == 0, "timer-close wioClose failed");
    require(st.closes == 1, "timer-close callback did not run exactly once");

    for (int i = 0; i < 50; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.closes == 1, "a deleted timeout fired after the io was freed");
    require(st.heartbeats == 0, "a deleted heartbeat fired after the io was freed");

    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "timer-close operations did not return to baseline");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 11: immediate close cancels a graceful drain.
// ---------------------------------------------------------------------------

static void testCloseDuringDrain(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "interrupted drain loop create failed");

    close_drain_state_t st     = {0};
    wio_t              *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, closeDrainAccept);
    require(server != NULL, "interrupted drain server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "interrupted drain connection was not accepted");

    (void) forceQueuedSend(st.conn, env->buffer_pool, 'F', SEND_TEST_BACKPRESSURE_BYTES);
    const int fd = wioGetFD(st.conn);
    wioCloseAfterDrain(st.conn);
    require(st.closes == 0 && wioIsDraining(st.conn) && wioGetIocpLiveRecords(st.conn) > 0,
            "drain test requires an active send and deadline");
    wioClose(st.conn);
    require(st.closes == 1 && ! wioExists(loop, fd), "close did not interrupt the active drain");

    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "interrupted drain operations did not return to baseline");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 12: a WSASend callback can close its socket synchronously.
// ---------------------------------------------------------------------------

typedef struct send_close_state_s
{
    wio_t *conn;
    int    write_callbacks;
    int    closed;
} send_close_state_t;

static void sendCloseNotify(wio_t *io)
{
    send_close_state_t *st = weventGetUserdata(io);
    require(wioIsClosed(io) && wioGetFD(io) >= 0 && io->pending && wioGetIocpLiveRecords(io) == 1,
            "WSASend close callback lost its dispatching operation");
    st->closed++;
}

static void sendThenClose(wio_t *io)
{
    send_close_state_t *st = weventGetUserdata(io);
    st->write_callbacks++;
    const int fd   = wioGetFD(io);
    wloop_t  *loop = io->loop;
    wioClose(io);
    require(st->closed == 1 && ! wioExists(loop, fd), "send completion held a terminal descriptor");
}

static void sendCloseAccept(wio_t *connio)
{
    send_close_state_t *st = weventGetUserdata(connio);
    require(st->conn == NULL, "send-close test accepted more than one connection");
    st->conn = connio;
    wioSetCallBackClose(connio, sendCloseNotify);

    int send_buffer_size = 1024;
    require(setsockopt(
                wioGetFD(connio), SOL_SOCKET, SO_SNDBUF, (const char *) &send_buffer_size, sizeof(send_buffer_size)) ==
                0,
            "failed to reduce the send-close socket buffer");
}

static void testWriteCallbackClose(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    send_close_state_t st     = {0};
    wio_t             *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, sendCloseAccept);
    require(server != NULL, "send-close server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.conn != NULL, "send-close connection was not accepted");

    for (int i = 0; i < 4096 && st.conn->iocp_send_active == NULL; ++i)
    {
        require(wioWrite(st.conn, makeFilledBuffer(env->buffer_pool, 'C', SEND_TEST_CHUNK_SIZE)) >= 0,
                "failed while forcing send-close WSASend");
    }
    require(st.conn->iocp_send_active != NULL, "send-close test did not force WSASend");
    wioSetCallBackWrite(st.conn, sendThenClose);
    setSocketNonblocking(client);

    char discard_buffer[16384];
    for (int attempt = 0; attempt < 20000 && st.closed == 0; ++attempt)
    {
        wloopProcessEvents(loop, 1);
        while (recv(client, discard_buffer, sizeof(discard_buffer), 0) > 0)
        {
        }
        int err = WSAGetLastError();
        require(err == WSAEWOULDBLOCK || st.closed != 0, "unexpected recv error in send-close test");
    }
    require(st.write_callbacks == 1, "send-close write callback did not run exactly once");
    require(st.closed == 1, "send callback did not close exactly once");

    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "send-close test operations did not drain");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 14: ConnectEx installs the public connect timeout, and every completion
// path removes it again.
// ---------------------------------------------------------------------------

enum
{
    // Distinctive value: neither the default nor any other timeout in this file.
    CONNECT_TIMER_CUSTOM_TIMEOUT_MS = 4321
};

typedef struct connect_timer_state_s
{
    int connected;
    int closed;
    int accepted;
    int error;
    wio_connect_failure_t connect_failure;
} connect_timer_state_t;

static void connectTimerAccept(wio_t *connio)
{
    connect_timer_state_t *st = weventGetUserdata(connio);
    st->accepted++;
}

static void connectTimerConnected(wio_t *io)
{
    connect_timer_state_t *st = weventGetUserdata(io);
    st->connected++;
}

static void connectTimerClosed(wio_t *io)
{
    connect_timer_state_t *st = weventGetUserdata(io);
    require(wioIsClosed(io) && io->connect_timer == NULL, "closing ConnectEx retained its timer");
    st->error = wioGetError(io);
    st->connect_failure = wioGetConnectFailure(io);
    st->closed++;
}

static void testConnectAdmissionRefusal(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "connect admission loop setup failed");
    const uint32_t        operations = wloopGetIocpLiveOperations(loop);
    connect_timer_state_t st         = {0};
    wio_t                *client     = wioCreateSocket(loop, "127.0.0.1", 1, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
    require(client != NULL, "connect admission client create failed");
    weventSetUserData(client, &st);
    wioSetCallBackConnect(client, connectTimerConnected);
    wioSetCallBackClose(client, connectTimerClosed);

    require(wloopRequestQuiesce(loop), "failed to request quiescence before connect");
    wloopBeginQuiesce(loop);
    const int fd = wioGetFD(client);
    require(wioConnect(client) == WSA_OPERATION_ABORTED && st.error == WSA_OPERATION_ABORTED && ! wioExists(loop, fd) &&
                loop->ntimers == 0,
            "connect admission refusal did not close the socket without a timer");
    require(st.connected == 0 && st.closed == 1 && st.connect_failure == kWioConnectFailureNone &&
                wloopGetIocpLiveOperations(loop) == operations,
            "connect admission refusal invoked the wrong callback or posted native work");
    wloopQuiesceNormalWork(loop);
    wloopDestroy(&loop);
    require(st.closed == 1, "connect admission cleanup repeated the close");
}

static void testConnectFailureOrigin(env_t *env)
{
    wloop_t       *loop       = createRunningTestLoop(env, 0);
    const uint32_t operations = wloopGetIocpLiveOperations(loop);
    // The same native error can come from registration or ConnectEx itself.
    static const struct
    {
        bool                  association;
        int                   error;
        wio_connect_failure_t expected;
    } cases[] = {
        {true, WSAECONNREFUSED, kWioConnectFailureNone},
        {false, WSAECONNREFUSED, kWioConnectFailed},
        {false, WSAENETUNREACH, kWioConnectFailed},
        {false, WSAETIMEDOUT, kWioConnectTimedOut},
        {false, WSAECONNRESET, kWioConnectFailureNone},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        connect_timer_state_t st     = {0};
        wio_t                *client = wioCreateSocket(loop, "127.0.0.1", 1, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
        require(client && wioGetConnectFailure(client) == kWioConnectFailureNone, "fresh WIO inherited a failed dial");
        weventSetUserData(client, &st);
        wioSetCallBackConnect(client, connectTimerConnected);
        wioSetCallBackClose(client, connectTimerClosed);
        if (cases[i].association)
            wioIocpTestFailNextAssociation(cases[i].error);
        else
            wioIocpTestFailNextConnect(cases[i].error);
        require(wioConnect(client) == cases[i].error && st.error == cases[i].error &&
                    st.connect_failure == cases[i].expected,
                "immediate ConnectEx failure lost its origin or native code");
        require(st.closed == 1 && ! st.connected && ! loop->ntimers && wloopGetIocpLiveOperations(loop) == operations,
                "failed ConnectEx leaked a timer, operation or notification");
    }
    wloopDestroy(&loop);
}

static void testConnectTimerLifecycle(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "connect-timer loop create failed");

    connect_timer_state_t st     = {0};
    wio_t                *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, connectTimerAccept);
    require(server != NULL, "connect-timer server create failed");
    weventSetUserData(server, &st);
    require(loop->ntimers == 0, "listener startup unexpectedly armed a timer");

    uint16_t port = boundPort(server);

    // A custom timeout must be honored exactly like the readiness backend does.
    wio_t *client = wioCreateSocket(loop, "127.0.0.1", port, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
    require(client != NULL, "connect-timer client create failed");
    weventSetUserData(client, &st);
    wioSetCallBackConnect(client, connectTimerConnected);
    wioSetCallBackClose(client, connectTimerClosed);
    wioSetConnectTimeout(client, CONNECT_TIMER_CUSTOM_TIMEOUT_MS);

    require(wioConnect(client) == 0, "connect-timer wioConnect failed");
    require(client->connect_timer != NULL, "ConnectEx did not arm a connect timeout");
    require(((wtimeout_t *) client->connect_timer)->timeout == CONNECT_TIMER_CUSTOM_TIMEOUT_MS,
            "ConnectEx ignored the custom wioSetConnectTimeout value");
    require(loop->ntimers == 1, "ConnectEx did not register its connect timer with the loop");

    for (int i = 0; i < 500 && (st.connected == 0 || st.accepted == 0); ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.connected == 1, "connect-timer callback did not run exactly once");
    require(client->connect_timer == NULL, "a completed ConnectEx left its connect timer armed");
    require(loop->ntimers == 0, "a completed ConnectEx left its timer in the loop timer heap");

    wioClose(client);
    require(st.closed == 1, "connect-timer client did not close exactly once");
    for (int i = 0; i < 60; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.closed == 1, "a deleted connect timer fired after the connection closed");

    // Without an explicit timeout the public default applies.
    wio_t *defaulted = wioCreateSocket(loop, "127.0.0.1", port, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
    require(defaulted != NULL, "default-timeout client create failed");
    weventSetUserData(defaulted, &st);
    require(wioConnect(defaulted) == 0, "default-timeout wioConnect failed");
    require(defaulted->connect_timer != NULL, "ConnectEx did not arm the default connect timeout");
    require(((wtimeout_t *) defaulted->connect_timer)->timeout == WIO_DEFAULT_CONNECT_TIMEOUT,
            "ConnectEx did not fall back to WIO_DEFAULT_CONNECT_TIMEOUT");

    // Close before ConnectEx completes and verify the timer is gone.
    wioClose(defaulted);
    require(loop->ntimers == 0, "close left the connect timer armed");

    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "connect-timer operations did not drain");
    require(loop->ntimers == 0, "connect-timer test leaked a timer");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 15: a callback-driven one-shot restart must post a single WSARecv
// using the capacity selected by the receive that just completed.
// ---------------------------------------------------------------------------

static const struct
{
    uint32_t capacity;
    uint32_t length;
} read_restart_steps[] = {
    {kTestSmallBufferSize, kTestSmallBufferSize},
    {kTestMediumBufferSize, kTestMediumBufferSize},
    {kTestLargeBufferSize, 1},
    {kTestLargeBufferSize, 1},
};

typedef struct read_restart_state_s
{
    wio_t *conn;
    size_t reads;
} read_restart_state_t;

static void requireReadRestartCapacity(const read_restart_state_t *st)
{
    const woverlapped_t *record = st->conn->iocp_posted_head;
    require(record != NULL && record->kind == WOVERLAPPED_RECV, "read-restart did not post a receive record");
    require(record->buf.len == read_restart_steps[st->reads].capacity, "read-restart posted the wrong TCP buffer tier");
}

static void readRestartRead(wio_t *io, sbuf_t *buf)
{
    read_restart_state_t *st = weventGetUserdata(io);
    require(st->reads < ARRAY_SIZE(read_restart_steps), "read-restart received an extra callback");
    require(sbufGetLength(buf) == read_restart_steps[st->reads].length,
            "read-restart changed the queued receive length");
    for (size_t i = 0; i < sbufGetLength(buf); ++i)
        require(sbufGetRawPtr(buf)[i] == (uint8_t) ('1' + st->reads),
                "read-restart changed or reordered payload bytes");
    ++st->reads;
    bufferpoolReuseBuffer(io->loop->bufpool, buf);

    if (st->reads < ARRAY_SIZE(read_restart_steps))
    {
        require(wioReadOnce(io) == 0, "read-restart could not restart the one-shot read");
        require(liveUncancelledReceives(io) == 1, "callback-driven restart did not post exactly one WSARecv");
        requireReadRestartCapacity(st);
    }
}

static void readRestartAccept(wio_t *connio)
{
    read_restart_state_t *st = weventGetUserdata(connio);
    require(st->conn == NULL, "read-restart test accepted more than one connection");
    st->conn = connio;
    wioSetCallBackRead(connio, readRestartRead);
}

static void testReadRestartFromCallback(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "read-restart loop create failed");

    read_restart_state_t st     = {0};
    wio_t               *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, readRestartAccept);
    require(server != NULL, "read-restart server create failed");
    weventSetUserData(server, &st);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 200 && st.conn == NULL; ++i)
        wloopProcessEvents(loop, 10);
    require(st.conn != NULL, "read-restart connection was not accepted");

    // Stage both full receives at the peer before posting the first WSARecv.
    char payload[kTestSmallBufferSize + kTestMediumBufferSize];
    memorySet(payload, '1', kTestSmallBufferSize);
    memorySet(payload + kTestSmallBufferSize, '2', kTestMediumBufferSize);
    for (size_t sent = 0; sent < sizeof(payload);)
    {
        const int progress = send(client, payload + sent, (int) (sizeof(payload) - sent), 0);
        require(progress > 0, "read-restart full payload send failed");
        sent += (size_t) progress;
    }
    u_long queued = 0;
    for (int spin = 0; spin < 500 && queued < sizeof(payload); ++spin)
    {
        require(ioctlsocket(wioGetFD(st.conn), FIONREAD, &queued) == 0, "read-restart could not inspect queued input");
        if (queued < sizeof(payload))
            wloopProcessEvents(loop, 10);
    }
    require(queued == sizeof(payload), "read-restart full payload did not arrive before reading");
    require(wioReadOnce(st.conn) == 0, "read-restart could not start the one-shot read");
    requireReadRestartCapacity(&st);

    // Repeated read starts must be idempotent, matching the readiness backend.
    require(liveUncancelledReceives(st.conn) == 1, "the one-shot start did not post exactly one receive");
    require(wioReadStart(st.conn) == 0, "a repeated wioReadStart failed");
    require(liveUncancelledReceives(st.conn) == 1, "a repeated wioReadStart posted a second WSARecv");
    require(wioGetIocpLiveRecords(st.conn) == 1, "a repeated wioReadStart allocated a second receive record");

    for (int spin = 0; spin < 500 && st.reads < 2; ++spin)
        wloopProcessEvents(loop, 10);
    require(st.reads == 2, "read-restart did not deliver both full receives");

    for (size_t i = 2; i < ARRAY_SIZE(read_restart_steps); ++i)
    {
        require(wioIsOpened(st.conn) && liveUncancelledReceives(st.conn) == 1 && wioGetIocpLiveRecords(st.conn) == 1,
                "callback restart left the wrong number of receives after dispatch");
        const char byte = (char) ('1' + i);
        require(send(client, &byte, 1, 0) == 1, "read-restart short send failed");
        for (int spin = 0; spin < 500 && st.reads == i; ++spin)
            wloopProcessEvents(loop, 10);
        require(st.reads == i + 1, "read-restart did not deliver the short receive");
    }

    require(liveUncancelledReceives(st.conn) == 0, "the final one-shot read left a receive posted");
    require(wioGetIocpLiveRecords(st.conn) == 0, "the final one-shot read left a receive record live");
    wioClose(st.conn);
    wioClose(server);
    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "read-restart operations did not drain");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Tests 16-18: AcceptEx capacity survives transient repost failures, its retry
// never outlives the listener, and a persistent total failure closes visibly.
// ---------------------------------------------------------------------------

enum
{
    // Duplicated from ACCEPTEX_NUM in overlapio.c so the test fails if the
    // production target drifts without anyone noticing.
    ACCEPTEX_TARGET_SLOTS = 10,
    // Duplicated from ACCEPTEX_RETRY_ZERO_SLOT_MAX.
    ACCEPTEX_ZERO_SLOT_BUDGET = 8
};

typedef struct accept_recovery_state_s
{
    int accepted;
    int listener_closes;
    int      error;
    uint32_t remaining;
} accept_recovery_state_t;

static void acceptRecoveryAccept(wio_t *connio)
{
    accept_recovery_state_t *st = weventGetUserdata(connio);
    st->accepted++;
    wioClose(connio);
}

static void acceptRecoveryListenerClose(wio_t *io)
{
    accept_recovery_state_t *st = weventGetUserdata(io);
    require(wioIsClosed(io) && io->iocp_accept_retry_timer == NULL,
            "closing listener left an AcceptEx retry scheduled");
    st->remaining = io->iocp_accept_records;
    st->error     = wioGetError(io);
    st->listener_closes++;
}

static void testAcceptExSlotRecovery(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "accept-recovery loop create failed");
    const size_t baseline = masterpoolGetCheckedOut(env->wio_master);

    accept_recovery_state_t st     = {0};
    wio_t                  *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, acceptRecoveryAccept);
    require(server != NULL, "accept-recovery server create failed");
    weventSetUserData(server, &st);
    require(server->iocp_accept_records == ACCEPTEX_TARGET_SLOTS, "listener did not start with ten live accept slots");
    require(server->iocp_accept_retry_timer == NULL, "a healthy listener startup scheduled a replenishment retry");

    // Fail exactly the repost that follows the first successful accept.
    wioIocpTestForceAcceptExFailures(1, WSAENOBUFS);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 500 && st.accepted == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.accepted == 1, "accept-recovery listener did not accept the first client");
    require(wioIocpTestPendingAcceptExFailures() == 0, "the injected AcceptEx failure was never consumed");
    require(server->iocp_accept_records == ACCEPTEX_TARGET_SLOTS - 1,
            "a failed repost did not cost exactly one live accept slot");
    require(server->iocp_accept_retry_timer != NULL, "a failed repost did not schedule a replenishment retry");

    // Let the backoff fire and restore the missing slot.
    for (int i = 0; i < 400 && server->iocp_accept_records < ACCEPTEX_TARGET_SLOTS; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(server->iocp_accept_records == ACCEPTEX_TARGET_SLOTS,
            "the replenishment retry did not restore the listener to ten slots");
    require(server->iocp_accept_retry_timer == NULL, "a successful replenishment left a retry scheduled");

    // The listener must still accept normally afterwards.
    SOCKET second = connectClient(boundPort(server));
    for (int i = 0; i < 500 && st.accepted < 2; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(st.accepted == 2, "the recovered listener stopped accepting connections");

    closesocket(client);
    closesocket(second);
    wioClose(server);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "accept-recovery operations did not drain");
    require(masterpoolGetCheckedOut(env->wio_master) == baseline, "accept records leaked after the listener closed");
    wloopDestroy(&loop);
}

static void testAcceptExRetryCancellation(env_t *env, bool pending)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "retry-cancel loop create failed");
    const size_t baseline = masterpoolGetCheckedOut(env->wio_master);

    accept_recovery_state_t st     = {0};
    wio_t                  *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, acceptRecoveryAccept);
    require(server != NULL, "retry-cancel server create failed");
    weventSetUserData(server, &st);
    wioSetCallBackClose(server, acceptRecoveryListenerClose);

    wioIocpTestForceAcceptExFailures(1, WSAENOBUFS);

    SOCKET client = connectClient(boundPort(server));
    for (int i = 0; i < 500 && st.accepted == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    // The retry is scheduled during the same pass that dispatched the accept, and
    // a freshly armed timer cannot fire before the next pass, so it is observable.
    require(st.accepted == 1, "retry-cancel listener did not accept its client");
    require(server->iocp_accept_retry_timer != NULL, "no replenishment retry was scheduled after the failed repost");
    require(loop->ntimers == 1, "the replenishment retry was not registered with the loop");

    // The timer can still be in the heap or already pending for delivery.
    if (pending)
        wtimerTestMakePendingOneShot(server->iocp_accept_retry_timer);
    wioClose(server);
    require(st.listener_closes == 1, "retry-cancel listener did not close exactly once");
    require(loop->ntimers == 0, "closing the listener left its retry timer in the loop timer heap");

    closesocket(client);
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "retry-cancel operations did not drain");
    require(masterpoolGetCheckedOut(env->wio_master) == baseline, "retry-cancel leaked live accept records");

    // Well past the retry delay: a stale callback or a re-armed timer would show
    // up here, potentially on a recycled descriptor generation.
    for (int i = 0; i < 60; ++i)
    {
        wloopProcessEvents(loop, 10);
    }
    require(loop->ntimers == 0, "a stale replenishment retry reappeared after the listener closed");
    require(st.listener_closes == 1, "a stale replenishment retry closed the listener again");
    wloopDestroy(&loop);
}

static void testAcceptExPersistentFailureCloses(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "zero-slot loop create failed");

    accept_recovery_state_t st     = {0};
    wio_t                  *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, acceptRecoveryAccept);
    require(server != NULL, "zero-slot server create failed");
    weventSetUserData(server, &st);
    wioSetCallBackClose(server, acceptRecoveryListenerClose);

    const uint16_t port = boundPort(server);

    // Fail every AcceptEx submission from now on: each accept costs one slot that
    // can never be replaced, and once the listener has none left the bounded
    // zero-slot retry budget must turn the failure into a visible close.
    wioIocpTestForceAcceptExFailures(4096, WSAENOBUFS);

    SOCKET clients[ACCEPTEX_TARGET_SLOTS];
    for (int i = 0; i < ACCEPTEX_TARGET_SLOTS; ++i)
    {
        clients[i] = connectClient(port);
    }

    // The whole budget is 25+50+100+200+400+800+1000+1000 ms of backoff, so allow
    // a generous margin before declaring the listener stuck.
    for (int i = 0; i < 2000 && st.listener_closes == 0; ++i)
    {
        wloopProcessEvents(loop, 10);
    }

    require(st.accepted == ACCEPTEX_TARGET_SLOTS, "every initially posted accept slot should have accepted once");
    require(st.listener_closes == 1, "a listener that lost every accept slot did not close exactly once");
    require(st.error == WSAENOBUFS, "the exhausted listener did not publish the submission error");
    require(st.remaining == 0, "the closed listener left live accept records behind");
    require(loop->ntimers == 0, "the closed listener left a timer in the loop timer heap");

    // Disarm so later tests submit real AcceptEx requests again.
    wioIocpTestForceAcceptExFailures(0, 0);

    for (int i = 0; i < ACCEPTEX_TARGET_SLOTS; ++i)
    {
        closesocket(clients[i]);
    }
    require(pumpUntilOnlyWakeOperationRemains(loop, 500), "zero-slot operations did not drain");
    wloopDestroy(&loop);
}

// ---------------------------------------------------------------------------
// Test 13: destroying a loop with AcceptEx records still posted drains cleanly.
// ---------------------------------------------------------------------------

static void neverAccept(wio_t *connio)
{
    (void) connio;
}

static void testDestroyWithPending(env_t *env)
{
    wloop_t *loop = createRunningTestLoop(env, 0);
    require(loop != NULL, "loop create failed");

    wio_t *server = wloopCreateTcpServer(loop, "127.0.0.1", 0, neverAccept);
    require(server != NULL, "tcp server create failed");
    require(wloopGetIocpPostedOperations(loop) >= 1, "listener posted no AcceptEx records");

    // No client connects: the AcceptEx records stay posted. wloopDestroy must
    // request cancellation and drain their completions before freeing memory
    // rather than closing the IOCP handle out from under them.
    wloopDestroy(&loop);
    // Reaching here without a hang or crash is the assertion; the drain has a
    // diagnostic deadline so a stuck operation cannot block forever.
}

static int detachAssociatedSocket(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 2;
    env_t env;
    envSetup(&env);
    wloop_t *loop = wloopCreate(0, env.buffer_pool, 0);
    if (loop == NULL)
        return 2;
    wio_t *io = wioCreateSocket(loop, "127.0.0.1", 0, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
    if (io == NULL || wioAdd(io, NULL, WW_READ) != 0 || wioDel(io, WW_READ) != 0 || ! io->iocp_associated ||
        io->events != 0 || io->pending || wioGetIocpLiveRecords(io) != 0)
        return 2;

    // The stopped socket has no pending operation, but is still bound to the source completion port.
    wioDetach(io);
    return 0;
}

int main(int argc, char **argv)
{
    testCaseSet("iocp_native_test");
    if (argc == 2 && strcmp(argv[1], "--detach-associated") == 0)
        return detachAssociatedSocket();

    WSADATA wsa;
    require(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");

    require(strcmp(wioGetEngine(), "iocp") == 0, "native IOCP backend not selected");
    require(ares_library_init(ARES_LIB_INIT_ALL) == ARES_SUCCESS, "c-ares library init failed");

    env_t env;
    envSetup(&env);

    wchar_t executable[MAX_PATH];
    DWORD   length = GetModuleFileNameW(NULL, executable, ARRAY_SIZE(executable));
    require(length > 0 && length < ARRAY_SIZE(executable), "cannot locate IOCP handoff test executable");
    require(_wspawnl(_P_WAIT, executable, L"iocp_native_test", L"--detach-associated", (wchar_t *) NULL) == 1,
            "handoff accepted a socket already associated with the source completion port");

    testPreRunPostDefersNativeWakeRead(&env, true);
    testPreRunPostDefersNativeWakeRead(&env, false);
    testClosedWakeReaderRejectsForeignPosts(&env);
    testDirectStreamWriteAdmission(&env);
    testDirectDatagramWriteAdmission(&env);
    testTrackedUdpTruncation(&env);
    testCrossLoopNestedWriteAdmission(&env);
    testAcceptedCrossLoopWriteCallbackAuthority(&env);
    testOwnerWriteFailure(&env);
#ifdef WW_IOCP_TEST_TCP_ADAPTER
    testAdapterWriteFailure(&env, kAdapterWriteError);
    testAdapterWriteFailure(&env, kAdapterFinishError);
    testAdapterWriteFailure(&env, kAdapterOverflow);
#endif
    testCrossLoopCloseSettlement(&env, false);
    testCrossLoopCloseSettlement(&env, true);
    testNestedCrossLoopCloseUsesOwnerThread(&env);
    testEchoRoundTrip(&env);
    testCloseListenerFromAccept(&env);
    testReadCallbackCloses(&env);
    testReleaseReceiveWithoutClose(&env, false);
    testReleaseReceiveWithoutClose(&env, true);
    testReadStopAfterDequeue(&env);
    testTcpReadPause(&env, kResumePausedRead);
    testTcpReadPause(&env, kClosePausedRead);
    testTcpReadPause(&env, kWatchPausedEOF);
    testTcpReadPause(&env, kResumeHookedEOF);
    testTcpReadPause(&env, kWatchHookedEOF);
    testCloseAndDescriptorReuse(&env, kPostedReceive);
    testCloseAndDescriptorReuse(&env, kPendingReceive);
    testCloseAndDescriptorReuse(&env, kSuppressedReceive);
    testDescriptorCloseOwnership(&env);
    testConnectCallbackCloseAndFamilies(&env);
    for (connecting_output_t mode = kConnectDrain; mode <= kConnectWriteError; ++mode)
        testConnectWithPreBoundSocket(&env, mode);
    testAsyncDnsResolvesUnderIocp(&env);
    testAsyncDnsTcpConnectWaitsForReadiness(&env);
    testAsyncDnsPollsEveryWatchedSocket(&env);
    testPartialSendPublishesBeforeStopRequest(&env);
    testPartialSendPublishesAfterStopRequest(&env);
    testClosedAdmissionRejectsExistingActiveQueue(&env);
    testEmptyStreamWrite(&env, false);
    testEmptyStreamWrite(&env, true);
    testSerializedSendQueue(&env);
    testCloseDrainsWriteQueue(&env);
    testAttachedWriteOnEOF(&env, false, false);
    testAttachedWriteOnEOF(&env, true, false);
    testAttachedWriteOnEOF(&env, false, true);
    testAttachedWriteOnEOF(&env, true, true);
    testCloseTimeoutForcesClose(&env);
    testCloseDeletesTimers(&env);
    testCloseDuringDrain(&env);
    testWriteCallbackClose(&env);
    testConnectAdmissionRefusal(&env);
    testConnectFailureOrigin(&env);
    testConnectTimerLifecycle(&env);
    testReadRestartFromCallback(&env);
    testAcceptExSlotRecovery(&env);
    testAcceptExRetryCancellation(&env, false);
    testAcceptExRetryCancellation(&env, true);
    testAcceptExPersistentFailureCloses(&env);
    testDestroyWithPending(&env);

    envTeardown(&env);

    ares_library_cleanup();
    WSACleanup();
    printf("iocp_native_test: all checks passed\n");
    return 0;
}

#endif // EVENT_IOCP
