#ifndef WW_LOOP_H_
#define WW_LOOP_H_

#include "wdef.h"
#include "wexport.h"
#include "wplatform.h"

#include "buffer_pool.h"
#include "list.h"
#include "wsocket.h"

// Upper bound on any fd used as a dense-array index. Bounds loop->ios at
// ~64 MB worst-case on 64-bit and keeps `2 * fd` below INT_MAX. Must exceed
// the process fd limit (`ulimit -n`); raise it if a deployment runs a higher one.
#define WIO_MAX_FD (1 << 22) // 4,194,304

typedef struct wloop_s  wloop_t;
typedef struct wevent_s wevent_t;

typedef void (*WLoopDeferredFn)(void *userdata);

/* Caller-owned, zero-initialized, stable-address wakeup; do not copy while pending. */
typedef struct wloop_deferred_s
{
    struct list_node node;
    wloop_t         *loop;
    WLoopDeferredFn  run;
    void            *userdata;
} wloop_deferred_t;

// NOTE: The following structures are subclasses of wevent_t,
// inheriting wevent_t data members and function members.
typedef struct widle_s    widle_t;
typedef struct wtimer_s   wtimer_t;
typedef struct wtimeout_s wtimeout_t;
typedef struct wperiod_s  wperiod_t;
typedef struct wio_s      wio_t;

typedef void (*wevent_cb)(wevent_t *ev);
typedef void (*widle_cb)(widle_t *idle);
typedef void (*wtimer_cb)(wtimer_t *timer);
typedef void (*wio_cb)(wio_t *io);

typedef void (*waccept_cb)(wio_t *io);
typedef void (*wconnect_cb)(wio_t *io);
typedef void (*wread_cb)(wio_t *io, sbuf_t *buf);
typedef void (*wwrite_cb)(wio_t *io);
typedef void (*wclose_cb)(wio_t *io);

typedef enum
{
    WLOOP_STATUS_STOP,
    WLOOP_STATUS_RUNNING,
    WLOOP_STATUS_PAUSE,
    WLOOP_STATUS_DESTROY
} wloop_status_e;

typedef enum wloop_run_result_e
{
    kWLoopRunNoEvents            = 0,
    kWLoopRunQuiesced            = 1,
    kWLoopRunErrorNull           = -1,
    kWLoopRunErrorAlreadyRunning = -2,
    kWLoopRunErrorWakeupInit     = -3,
    kWLoopRunErrorBackend        = -4
} wloop_run_result_e;

typedef enum
{
    WEVENT_TYPE_NONE    = 0,
    WEVENT_TYPE_IO      = 0x00000001,
    WEVENT_TYPE_TIMEOUT = 0x00000010,
    WEVENT_TYPE_PERIOD  = 0x00000020,
    WEVENT_TYPE_TIMER   = WEVENT_TYPE_TIMEOUT | WEVENT_TYPE_PERIOD,
    WEVENT_TYPE_IDLE    = 0x00000100,
    WEVENT_TYPE_CUSTOM  = 0x00000400, // 1024
} wevent_type_e;

#define WEVENT_LOWEST_PRIORITY          (-5)
#define WEVENT_LOW_PRIORITY             (-3)
#define WEVENT_NORMAL_PRIORITY          0
#define WEVENT_HIGH_PRIORITY            3
#define WEVENT_HIGHEST_PRIORITY         5
#define WEVENT_PRIORITY_SIZE            (WEVENT_HIGHEST_PRIORITY - WEVENT_LOWEST_PRIORITY + 1)
#define WEVENT_PRIORITY_INDEX(priority) (priority - WEVENT_LOWEST_PRIORITY)

/* Shared owner-thread accessors for wevent_t, wio_t, wtimer_t and widle_t handles.
 * A WIO must be attached. The same rules apply as for the WIO accessors below. */
WW_EXPORT void          weventSetID(void *event, uint64_t id);
WW_EXPORT void          weventSetCallBack(void *event, wevent_cb callback);
WW_EXPORT void          weventSetPriority(void *event, int priority);
WW_EXPORT void          weventSetUserData(void *event, void *userdata);
WW_EXPORT wloop_t      *weventGetLoop(const void *event);
WW_EXPORT wevent_type_e weventGetEventType(const void *event);
WW_EXPORT uint64_t      weventGetId(const void *event);
WW_EXPORT wevent_cb     weventGetCallBack(const void *event);
WW_EXPORT int           weventGetPriority(const void *event);
WW_EXPORT void         *weventGetUserdata(const void *event);

typedef enum
{
    WIO_TYPE_UNKNOWN = 0,
    WIO_TYPE_STDIN   = 0x00000001,
    WIO_TYPE_STDOUT  = 0x00000002,
    WIO_TYPE_STDERR  = 0x00000004,
    WIO_TYPE_STDIO   = 0x0000000F,

    WIO_TYPE_FILE = 0x00000010,

    WIO_TYPE_IP       = 0x00000100,
    WIO_TYPE_SOCK_RAW = 0x00000F00,

    WIO_TYPE_UDP = 0x00001000,
    // WIO_TYPE_KCP        = 0x00002000,
    WIO_TYPE_DTLS       = 0x00010000,
    WIO_TYPE_SOCK_DGRAM = 0x000FF000,

    WIO_TYPE_TCP = 0x00100000,
    // WIO_TYPE_SSL        = 0x01000000,
    // WIO_TYPE_TLS        = WIO_TYPE_SSL,
    WIO_TYPE_SOCK_STREAM = 0x0FF00000,

    WIO_TYPE_SOCKET = 0x0FFFFF00,
} wio_type_e;

typedef enum
{
    WIO_SERVER_SIDE = 0,
    WIO_CLIENT_SIDE = 1,
} wio_side_e;

typedef enum
{
    kWioConnectFailureNone = 0,
    kWioConnectFailed,
    kWioConnectTimedOut
} wio_connect_failure_t;

#define WIO_DEFAULT_CONNECT_TIMEOUT    10000 // ms
#define WIO_DEFAULT_CLOSE_TIMEOUT      60000 // ms
#define WIO_DEFAULT_KEEPALIVE_TIMEOUT  75000 // ms
#define WIO_DEFAULT_HEARTBEAT_INTERVAL 10000 // ms

// loop
#define WLOOP_FLAG_RUN_ONCE                   0x00000001
#define WLOOP_FLAG_AUTO_FREE                  0x00000002
#define WLOOP_FLAG_QUIT_WHEN_NO_ACTIVE_EVENTS 0x00000004
WW_EXPORT wloop_t *wloopCreate(int flags DEFAULT(WLOOP_FLAG_AUTO_FREE), buffer_pool_t *swimmingpool, long wid);

// WARN: Forbid to call wloopDestroy if WLOOP_FLAG_AUTO_FREE set.
WW_EXPORT void wloopDestroy(wloop_t **pp);

/* A synchronous write, direct traversal or cleanup can outlive a nested
 * callback. Save its loop independently of anything the callback can free. */
void wloopEnterOperation(void);
/* A lifecycle hook without an attached loop still owes one leave. */
void wloopLeaveOperation(wloop_t *loop);

/* Owner-local wakeup for component-inventoried work. Accepted entries run FIFO
 * in a bounded snapshot captured before polling on a subsequent outer turn.
 * Never inline. A false result (including duplicate submission or closed
 * admission) adds no work. An already-pending record stays queued.
 * Cancel removes either queued or captured work, without running a callback.
 * Quiescence/destruction unlink remaining records without delivery; their
 * owners must settle the underlying inventory, keeping records alive until
 * cancellation or dispatch. A callback may free or requeue its idle record.
 * Submission and cancellation require the owning worker. On a standalone loop
 * they require the exclusive loop owner (initially the creator, then the
 * dispatch thread). Wrong-thread calls abort the process.
 * Pending may also be inspected after an exclusive lifecycle handoff. */
WW_EXPORT bool     wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
WW_EXPORT bool     wloopDeferCancel(wloop_t *loop, wloop_deferred_t *item);
static inline bool wloopDeferPending(const wloop_deferred_t *item)
{
    return item->loop != NULL;
}

/* Single-step dispatch requires exclusive ownership. A stopped standalone loop
 * with open admission runs for one turn and returns to STOP. Wake-capable loops
 * prepare their watcher if needed. Timer-only loops may dispatch without WIO
 * resources. QUIT_WHEN_NO_ACTIVE_EVENTS applies only to wloopRun(), not a step. */
WW_EXPORT int wloopProcessEvents(wloop_t *loop, int timeout_ms DEFAULT(0));

// QUIT_WHEN_NO_ACTIVE_EVENTS exits after a pre-poll checkpoint when no ordinary
// active or queued custom/control work remains. RUN_ONCE ends after one turn.
WW_EXPORT wloop_run_result_e wloopRun(wloop_t *loop);
// NOTE: wloopStop called in loop-thread just set flag to quit in next loop,
// if called in other thread, it will wakeup loop-thread from blocking poll system call,
// then you should join loop thread to safely exit loop thread.
WW_EXPORT int            wloopStop(wloop_t *loop);
WW_EXPORT int            wloopPause(wloop_t *loop);
WW_EXPORT int            wloopResume(wloop_t *loop);
WW_EXPORT int            wloopWakeup(wloop_t *loop);
WW_EXPORT wloop_status_e wloopStatus(wloop_t *loop);

/**
 * @brief Publish a monotonic stop request and wake the poller. Thread-safe.
 *
 * The owner observes the request immediately before and after polling. A turn
 * already dispatching finishes normally before the next checkpoint. Requests
 * do not revoke in-flight work or close submission admission themselves.
 * The caller keeps the loop alive through the request.
 *
 * @return false for NULL or when the immediate wake could not be armed. The
 * request remains published and bounded polling still observes it.
 */
WW_EXPORT bool wloopRequestQuiesce(wloop_t *loop);

/** Thread-safe observation of the published request, not owner acknowledgement. */
WW_EXPORT bool wloopQuiesceRequested(wloop_t *loop);

/** Whether normal execution has ended. Requires owner-thread or exclusive access
 * to a live, non-NULL loop; a pending stop request alone does not change this. */
WW_EXPORT bool wloopIsQuiescing(const wloop_t *loop);

/** Close normal resource and raw-event admission under exclusive owner access.
 * Call outside dispatch/callback roots, before invoking quiescence cleanup.
 * This transition is idempotent and does not publish a stop request. */
WW_EXPORT void wloopBeginQuiesce(wloop_t *loop);

/** On the owning worker, cancel a live loop's pending normal work after dispatch returns. */
WW_EXPORT void wloopQuiesceNormalWork(wloop_t *loop);

/** Whether the current call tree is inside a normal callback admitted by this exact loop. */
WW_EXPORT bool wloopCurrentThreadInNormalCallback(wloop_t *loop);

WW_EXPORT void     wloopUpdateTime(wloop_t *loop);
WW_EXPORT uint64_t wloopNow(wloop_t *loop);            // s
WW_EXPORT uint64_t wloopNowMS(wloop_t *loop);          // ms
WW_EXPORT uint64_t wloopNowUS(wloop_t *loop);          // us
WW_EXPORT uint64_t wloopNowLoopRunTime(wloop_t *loop); // us

/** Cached monotonic milliseconds, in the same clock domain as getHRTimeUs().
 * Read on the loop's owning thread. This does not sample the clock or refresh
 * the cache; wloopUpdateTime() updates it during event-loop processing. */
WW_EXPORT uint64_t wloopNowMonotonicMS(wloop_t *loop);

// Returns the thread ID recorded at loop creation and refreshed by wloopRun().
WW_EXPORT long wloopGetThreadID(wloop_t *loop);
// Returns the ID of the WaterWall worker that owns this loop.
WW_EXPORT long wloopGetWID(wloop_t *loop);
// @return count of loop
WW_EXPORT uint64_t wloopCount(wloop_t *loop);
// @return number of ios
WW_EXPORT uint32_t wloopNIOS(wloop_t *loop);
// @return number of timers
WW_EXPORT uint32_t wloopNTimers(wloop_t *loop);
// @return number of idles
WW_EXPORT uint32_t wloopNIdles(wloop_t *loop);
// @return number of active events
WW_EXPORT uint32_t wloopNActives(wloop_t *loop);

// @return the loop threadlocal buffer pool
WW_EXPORT buffer_pool_t *wloopGetBufferPool(wloop_t *loop);

// userdata
WW_EXPORT void  wloopSetUserData(wloop_t *loop, void *userdata);
WW_EXPORT void *wloopGetUserData(wloop_t *loop);

#ifdef WATERWALL_WLOOP_TEST_HOOKS
typedef enum wloop_test_wake_backend_e
{
    kWLoopTestWakeBackendEventFD,
    kWLoopTestWakeBackendPipe,
    kWLoopTestWakeBackendSocketPair
} wloop_test_wake_backend_e;

void                      wloopTestSetNextWakeWriteError(int error);
void                      wloopTestSetNextWakeConfigError(int error);
void                      wloopTestRejectNextWakeRegistration(void);
uint64_t                  wloopTestWakeWriteAttempts(void);
bool                      wloopTestWakeupPending(wloop_t *loop);
wloop_test_wake_backend_e wloopTestWakeBackend(void);
#endif

// Idle and timer registration require a live, non-NULL loop. Closed admission
// still returns NULL, as do invalid timeout or calendar parameters.
// idle
WW_EXPORT widle_t *widleAdd(wloop_t *loop, widle_cb cb, uint32_t repeat DEFAULT(INFINITE));
WW_EXPORT void     widleDelete(widle_t *idle);

// timer
WW_EXPORT wtimer_t *wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat DEFAULT(INFINITE));
/* A one-shot due after at least delay_ms of monotonic time, measured when armed.
 * Reset preserves that minimum delay from the time of the reset. */
WW_EXPORT wtimer_t *wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
/*
 * minute   hour    day     week    month       cb
 * 0~59     0~23    1~31    0~6     1~12
 *  -1      -1      -1      -1      -1          cron.minutely
 *  30      -1      -1      -1      -1          cron.hourly
 *  30      1       -1      -1      -1          cron.daily
 *  30      1       15      -1      -1          cron.monthly
 *  30      1       -1       5      -1          cron.weekly
 *  30      1        1      -1      10          cron.yearly
 */
WW_EXPORT wtimer_t *wtimerAddPeriod(wloop_t *loop, wtimer_cb cb, int8_t minute DEFAULT(0), int8_t hour DEFAULT(-1),
                                    int8_t day DEFAULT(-1), int8_t week DEFAULT(-1), int8_t month DEFAULT(-1),
                                    uint32_t repeat DEFAULT(INFINITE));

WW_EXPORT void wtimerDelete(wtimer_t *timer);
/* On the owner worker, clear the stored timer pointer and detach its userdata
 * before deleting it. The slot may contain NULL. Executing one-shots follow
 * the reclamation rules below. */
WW_EXPORT void wtimerDeleteAndClear(wtimer_t **slot);
/*
 * A due one-shot is already detached and marked for reclamation before its
 * callback runs. A successful reset revives it. If reset is refused, the
 * callback must clear every owner slot and represented work, then return
 * without deleting or retaining the executing timer. A callback suppressed by
 * quiescence is retained separately for owner-worker cleanup.
 *
 * Reset suppresses an old expiration waiting for dispatch but retains pending
 * ownership until dispatch releases it. Deleting after a successful reset is
 * safe, including from the timer's own callback; reclamation is deferred while
 * dispatch still references the timer.
 */
WW_EXPORT bool wtimerReset(wtimer_t *timer, uint32_t timeout_ms DEFAULT(0));

// io
//-----------------------low-level apis---------------------------------------
#define WW_READ  0x0001
#define WW_WRITE 0x0004
#define WW_RDWR  (WW_READ | WW_WRITE)
/*
const char* wioGetEngine() {
#ifdef EVENT_SELECT
    return  "select";
#elif defined(EVENT_POLL)
    return  "poll";
#elif defined(EVENT_EPOLL)
    return  "epoll";
#elif defined(EVENT_KQUEUE)
    return  "kqueue";
#elif defined(EVENT_IOCP)
    return  "iocp";
#elif defined(EVENT_PORT)
    return  "evport";
#else
    return  "noevent";
#endif
}
*/
WW_EXPORT const char *wioGetEngine(void);

#ifdef EVENT_IOCP
// Native IOCP accounting hooks (used by tests to assert a clean baseline).
WW_EXPORT uint32_t wloopGetIocpLiveOperations(wloop_t *loop);
WW_EXPORT uint32_t wloopGetIocpPostedOperations(wloop_t *loop);
WW_EXPORT uint32_t wioGetIocpLiveRecords(wio_t *io);
#endif

// Adopt a fresh descriptor or look up its open owner. On NULL a fresh fd
// stays caller-owned, including on nonblocking setup failure. A borrowed
// watcher or an owner inside its close callback retains its reservation.
// Handles expire at terminal close. Save the fd and WIO ID before calling out.
WW_EXPORT wio_t *wioGet(wloop_t *loop, int fd);
WW_EXPORT int    wioAdd(wio_t *io, wio_cb cb, int events DEFAULT(WW_READ));
WW_EXPORT int    wioDel(wio_t *io, int events DEFAULT(WW_RDWR));

// Detach on the original owner thread, then attach on the destination owner thread.
// Finish queued writes, stop readiness interest and disarm WIO timers before detach.
// The handoff must own the sole reference, including completion of pending dispatch.
// On native Windows IOCP, transfer the socket before it is associated with a completion port.
// Clear the close callback before detach. Register a new one only after attach.
// The exclusive handoff holder may inspect wioGetFD(), attach on the destination
// or call wioClose() to cancel even off-worker. wioCloseAsync() returns -1.
// Other operations require attachment. Setters (even clears), I/O and access
// to loop, context, callbacks or addresses are fatal during handoff. Simple
// scalar queries assert attachment in Debug. Never use io after publishing it.
WW_EXPORT void wioDetach(/*wloop_t* loop,*/ wio_t *io);
WW_EXPORT void wioAttach(wloop_t *loop, wio_t *io);
// Release a Waterwall watcher for an fd owned by another subsystem.
// This detaches a live wrapper and leaves the descriptor open. It cannot
// transfer a socket after graceful drain or terminal close has started.
WW_EXPORT void wioReleaseNoClose(wio_t *io);
WW_EXPORT bool wioExists(wloop_t *loop, int fd);

// wio_t fields
// NOTE: fd cannot be used as unique identifier, so we provide an id.
WW_EXPORT uint32_t         wioGetID(wio_t *io);
WW_EXPORT int              wioGetFD(const wio_t *io);
// Owner-thread mode selection on an open WIO, initially disabled for each newly
// adopted descriptor. May change before or after reads start, including from a
// read callback. The next read observes the mode; delivered buffers and queued
// writes retain their representations and ownership. Read stop/restart is not required.
// Creates no pipe; returns 0 when supported or -1 with ENOSYS otherwise.
// Supported NIO TCP reads fill a private pipe before delivery. Buffer length is
// the actual splice result; delivered wrappers have no dependency on the source WIO.
// Pipe creation failure falls back to an ordinary read for that delivery, leaving splice enabled.
WW_EXPORT int  wioEnableSplice(wio_t *io);
WW_EXPORT void wioDisableSplice(wio_t *io);
WW_EXPORT bool wioIsSpliceEnabled(const wio_t *io);
WW_EXPORT int              wioGetError(wio_t *io);
// A confirmed TCP dial failure or connect deadline, available during the close
// callback. None includes cancellation, setup errors and all failures after
// connect success, even if a queued write suppressed the connect callback.
WW_EXPORT wio_connect_failure_t wioGetConnectFailure(const wio_t *io);
WW_EXPORT int              wioGetEvents(wio_t *io);
WW_EXPORT int              wioGetREvents(wio_t *io);
WW_EXPORT wio_type_e       wioGetType(wio_t *io);
WW_EXPORT sockaddr_u      *wioGetLocaladdrU(wio_t *io);
WW_EXPORT sockaddr_u      *wioGetPeerAddrU(wio_t *io);
// Enable per-datagram local addressing before starting a wildcard UDP listener.
WW_EXPORT bool wioEnableDatagramLocalAddress(wio_t *io);
// Snapshot the packet destination and reply-source candidate in the read callback.
// AF_UNSPEC selects the socket default. At line creation udpReplySourceNeedsRoute() checks candidates
// from backends that report only the IPv4 destination. The caller supplies the logical listener port.
WW_EXPORT bool             wioGetDatagramLocalAddresses(wio_t *io, sockaddr_u *destination, sockaddr_u *reply_source);
WW_EXPORT struct sockaddr *wioGetLocaladdr(wio_t *io);
WW_EXPORT struct sockaddr *wioGetPeerAddr(wio_t *io);
WW_EXPORT void             wioSetContext(wio_t *io, void *ctx);
WW_EXPORT void            *wioGetContext(wio_t *io);
// Graceful output drain keeps the socket open under its original deadline.
// Terminal close immediately makes wioIsOpened false and wioIsClosed true,
// including during the close callback, which can still inspect the descriptor.
WW_EXPORT bool             wioIsOpened(wio_t *io);
WW_EXPORT bool             wioIsConnected(wio_t *io);
WW_EXPORT bool             wioIsClosed(wio_t *io);
WW_EXPORT bool             wioHasReadEOF(const wio_t *io);
WW_EXPORT bool             wioHasPeerWriteShutdown(const wio_t *io);
WW_EXPORT void             wioSetPeerWriteShutdownDetection(wio_t *io, bool enabled);

// iobuf
// #include "hbuf.h"
typedef struct fifo_buf_s wio_readbuf_t;
// NOTE: One loop per thread, one readbuf per loop.
// But you can pass in your own readbuf instead of the default readbuf to avoid memcopy.

// TCP pending bytes and original queue charge each have a fixed 16 MiB limit
// and include the write in progress.
WW_EXPORT size_t wioGetWriteBufSize(wio_t *io);
WW_EXPORT size_t wioGetWriteCharge(const wio_t *io);
#define wioCheckWriteComplete(io) (wioGetWriteBufSize(io) == 0)

WW_EXPORT uint64_t wioGetLastReadTime(wio_t *io);  // ms
WW_EXPORT uint64_t wioGetLastWriteTime(wio_t *io); // ms

// Terminal sockets ignore new callback and userdata registrations. An owner
// that takes over cleanup may explicitly clear its callback and userdata.
WW_EXPORT void wioSetCallBackAccept(wio_t *io, waccept_cb accept_cb);
WW_EXPORT void wioSetCallBackConnect(wio_t *io, wconnect_cb connect_cb);
WW_EXPORT void wioSetCallBackRead(wio_t *io, wread_cb read_cb);
// A successful stream EOF stops reads and consumes this callback with the
// socket still open. The callback owns close and may release the socket.
// Clearing it before an independent flush preserves accepted output even
// when peer write shutdown is confirmed. A new WIO starts without this policy.
WW_EXPORT void wioSetCallBackReadEOF(wio_t *io, wio_cb read_eof_cb);
WW_EXPORT void wioSetCallBackWrite(wio_t *io, wwrite_cb write_cb);
// One close owner. Consume its registration and call it synchronously under
// control authority with I/O disabled and the descriptor still reserved.
// This can destroy the calling adapter. Pass NULL to clear the registration.
// As with other setters, clear before detach and register only after attach.
WW_EXPORT void wioSetCallBackClose(wio_t *io, wclose_cb close_cb);
// get callbacks
WW_EXPORT waccept_cb  wioGetCallBackAccept(wio_t *io);
WW_EXPORT wconnect_cb wioGetCallBackConnect(wio_t *io);
WW_EXPORT wread_cb    wioGetCallBackRead(wio_t *io);
WW_EXPORT wwrite_cb   wioGetCallBackWrite(wio_t *io);
WW_EXPORT wclose_cb   wioGetCallBackClose(wio_t *io);

// connect timeout => wclose_cb
WW_EXPORT void wioSetConnectTimeout(wio_t *io, int timeout_ms DEFAULT(WIO_DEFAULT_CONNECT_TIMEOUT));
// close timeout => wclose_cb
WW_EXPORT void wioSetCloseTimeout(wio_t *io, int timeout_ms DEFAULT(WIO_DEFAULT_CLOSE_TIMEOUT));
// read timeout => wclose_cb
WW_EXPORT void wioSetReadTimeout(wio_t *io, int timeout_ms);
// write timeout => wclose_cb
WW_EXPORT void wiosSetWriteTimeout(wio_t *io, int timeout_ms);
// keepalive timeout => wclose_cb
WW_EXPORT void wioSetKeepaliveTimeout(wio_t *io, int timeout_ms DEFAULT(WIO_DEFAULT_KEEPALIVE_TIMEOUT));
/*
void send_heartbeat(wio_t* io) {
    static char buf[] = "PING\r\n";
    wioWrite(io, buf, 6);
}
wioSetHeartBeat(io, 3000, send_heartbeat);
*/
typedef void (*wio_send_heartbeat_fn)(wio_t *io);
// heartbeat interval => wio_send_heartbeat_fn
WW_EXPORT void wioSetHeartBeat(wio_t *io, int interval_ms, wio_send_heartbeat_fn fn);

// Nonblocking, poll IO events in the loop to call corresponding callback.
// A graceful drain refuses new reads, accepts and connects without interrupting
// pending output. Backend registration errors retire the owned socket.
// wioAdd(io, WW_READ) => accept => waccept_cb
WW_EXPORT int wioAccept(wio_t *io);

// connect => wioAdd(io, WW_WRITE) => wconnect_cb
// Failed owner connects follow the wioClose notification contract below.
WW_EXPORT int wioConnect(wio_t *io);

// Buffered reads require a loop with a buffer pool.
// wioAdd(io, WW_READ) => read => wread_cb
WW_EXPORT int wioRead(wio_t *io);
/** Suspend TCP producer reads for flow control. On IOCP, an already submitted
 * receive can complete while paused. wioRead() resumes delivery in order. */
WW_EXPORT void wioPauseTcpRead(wio_t *io);
/** While a TCP source waits for a peer, report EOF if no unread bytes precede it.
 * Preserve any data for wioRead(). Arming the watch can close the socket. */
WW_EXPORT int wioPauseTcpReadWatchingEOF(wio_t *io);
#define wioReadStart(io) wioRead(io)
#define wioReadStop(io)  wioDel(io, WW_READ)

// wioReadStart => wread_cb => wioReadStop
WW_EXPORT int wioReadOnce(wio_t *io);

// A failed owner write that closes the socket returns kWioWriteTerminal,
// even without a close callback. Never touch the old WIO or owner afterwards.
// A successful inline write callback can independently close or transfer the WIO.
enum
{
    kWioWriteTerminal = -2,
    kWioWriteOverflow = -3,
    kWioWriteDropped  = -4
};

// During normal operation, WIO access, writes, close and associated callbacks belong to its
// owning event worker. Foreign producers submit through the adapter's worker-message interface;
// serialization or target-loop admission does not transfer WIO ownership. Exclusive startup,
// explicit detach/attach and teardown retain their separate lifecycle contracts.
// An independent write is an owner-thread call outside an admitted normal callback. The backend
// admits it against the owner loop and owns the transferred buffer.
// wio_try_write => wioAdd(io, WW_WRITE) => write => wwrite_cb
// NOTE: The internal retry queue is a stream (TCP) behavior only. For UDP/raw io,
// wioWrite snapshots the current default peer address and delegates to
// wioWriteDatagram; datagrams are never queued for retry.
// An accepted empty TCP write recycles the ordinary or splice buffer and
// returns zero without sending, changing queued output or calling the write callback.
// On supported NIO builds, TCP splice wrappers arrive with their bodies already
// in private pipes. Real prefixes use send; bodies use splice. Short writes retain
// the remainder in the same FIFO queue as ordinary buffers, including the wrapper's
// private pipe. Completion returns the empty wrapper to bufferpoolReuseBuffer().
// Callers preserve final stream delivery order; different private bodies are independent.
// Cancellation drains the private pipe, closing the pair on unexpected drain failure.
WW_EXPORT int wioWrite(wio_t *io, sbuf_t *buf);

// TCP adapter admission. Consumes the buffer on all results. While connecting,
// output waits for successful connect notification. On kWioWriteOverflow the
// queued suffix is canceled. The adapter must fail a stream that lost bytes.
WW_MUST_USE WW_EXPORT int wioTryWriteTcp(wio_t *io, sbuf_t *buf);

// Same ownership, callback and return contracts as wioWrite. Set more_after only
// when nonempty bytes for this same TCP socket follow in the caller's current drain.
// Supporting NIO backends use it for the immediate send/splice attempt only. Queued
// retries recompute the hint from later bytes in the WIO queue. Other backends and
// non-TCP writes ignore it. No packet boundaries or reduced syscall count are promised.
WW_EXPORT int wioWriteWithHint(wio_t *io, sbuf_t *buf, bool more_after);

// Send one datagram to an explicit destination, without touching io->peeraddr.
// Supported only for WIO_TYPE_UDP and WIO_TYPE_IP; synchronous and nonblocking,
// the buffer is never enqueued and WW_WRITE is never registered to retry it.
//
// Buffer ownership: this function owns `buf` on every path and recycles it
// exactly once (on success, drop, and error alike). Callers must not recycle
// the buffer based on the return value.
//
// @return positive byte count: the datagram was sent.
//         0: no payload bytes were reported sent — the datagram was
//            deliberately dropped because the send would block
//            (EAGAIN/EWOULDBLOCK), was interrupted (EINTR), or hit transient
//            send-buffer pressure (ENOBUFS); a successfully sent zero-length
//            datagram also returns 0. Either way the buffer is consumed and
//            must not be retried.
//         kWioWriteTerminal: socket closed, including any inline notification.
//         -1: permanent error, invalid socket or refusal. A terminal socket
//             preserves its original error.
// Linux UDP splice sends validate total datagram size, retain prefix/body with MORE,
// and commit only after complete transfer. Fragment-layout/probe fallback occurs
// before assembly. Any incomplete assembly or commit failure retires the socket;
// the input is settled before close notification. Never reuse that socket.
// Ordinary UDP receive/write policy and raw-IP writes remain unchanged.
WW_EXPORT int wioWriteDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr);
// Same send and ownership contract, with an optional local UDP source address. The socket supplies the port.
WW_EXPORT int wioWriteDatagramFrom(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local_addr);
// Same ownership as wioWriteDatagramFrom(). Report transient loss as
// kWioWriteDropped, so a successful empty datagram can count as activity.
WW_MUST_USE WW_EXPORT int wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr,
                                                  const sockaddr_u *local_addr);

// Stop I/O, discard pending writes, notify once and release the descriptor
// before returning. Do not access io afterwards, even from the enclosing callback.
WW_EXPORT int wioClose(wio_t *io);
// Arm an independent flush of pending TCP output without calling out. On
// success detach owner callbacks and userdata before returning to the loop.
// On refusal the live owner retains the socket and its output.
WW_MUST_USE WW_EXPORT bool wioTryStartCloseDrain(wio_t *io);
// Drain healthy established TCP output under one fixed deadline, then close.
// May close immediately. Keep any attached owner valid through notification.
WW_EXPORT void wioCloseAfterDrain(wio_t *io);
// Record a terminal socket error for the close callback and close immediately.
WW_EXPORT int wioCloseWithError(wio_t *io, int error);
// Explicitly asynchronous request by loop, descriptor slot and WIO ID. A failed
// submission returns -1 and leaves ownership with the caller. The caller must
// protect the WIO through submission. This grants no foreign I/O authority.
WW_EXPORT int wioCloseAsync(wio_t *io);

//------------------high-level apis-------------------------------------------
// Use wioGet separately when ownership on failure matters. These helpers
// can return NULL both before adoption and after a later terminal failure.
// wRead, wRecv, wRecvFrom, waccept and wconnect install a non-NULL callback
// only after registration succeeds. An existing reader can still receive
// data during graceful drain even when a new registration returns NULL.
WW_EXPORT wio_t *wRead(wloop_t *loop, int fd, wread_cb read_cb);
// wWrite, wSend and wSendTo return the original open WIO if it still belongs to this loop.
// A synchronous callback may retire it, so a completed write can return NULL.
// They take ownership of buf on every result, including registration refusal.
WW_EXPORT wio_t *wWrite(wloop_t *loop, int fd, sbuf_t *buf, wwrite_cb write_cb DEFAULT(NULL));
// Owner cleanup also closes unregistered descriptors after normal admission closes.
// Borrowed watchers and terminal sockets retain their descriptor reservations.
WW_EXPORT void wClose(wloop_t *loop, int fd);

// tcp
WW_EXPORT wio_t *waccept(wloop_t *loop, int listenfd, waccept_cb accept_cb);
WW_EXPORT wio_t *wconnect(wloop_t *loop, int connfd, wconnect_cb connect_cb);
WW_EXPORT wio_t *wRecv(wloop_t *loop, int connfd, wread_cb read_cb);
// wioGet -> wioSetCallBackWrite -> wioWrite
WW_EXPORT wio_t *wSend(wloop_t *loop, int connfd, sbuf_t *buf, wwrite_cb write_cb DEFAULT(NULL));

// udp
WW_EXPORT void wioSetType(wio_t *io, wio_type_e type);
WW_EXPORT void wioSetLocaladdr(wio_t *io, struct sockaddr *addr, int addrlen);
WW_EXPORT void wioSetPeerAddr(wio_t *io, struct sockaddr *addr, int addrlen);
// NOTE: must call wioSetPeerAddr before wRecvFrom/wSendTo
WW_EXPORT wio_t *wRecvFrom(wloop_t *loop, int sockfd, wread_cb read_cb);
// wioGet -> wioSetCallBackWrite -> wioWrite
WW_EXPORT wio_t *wSendTo(wloop_t *loop, int sockfd, sbuf_t *buf, wwrite_cb write_cb DEFAULT(NULL));

//-----------------top-level apis---------------------------------------------
// @wioCreateSocket: socket -> bind -> listen
// sockaddr_set_ipport -> socket -> wioGet(loop, sockfd) ->
// side == WIO_SERVER_SIDE ? bind ->
// type & WIO_TYPE_SOCK_STREAM ? listen ->
WW_EXPORT wio_t *wioCreateSocket(wloop_t *loop, const char *host, int port, wio_type_e type DEFAULT(WIO_TYPE_TCP),
                                 wio_side_e side DEFAULT(WIO_SERVER_SIDE));
WW_EXPORT wio_t *wioCreateSocketWithOptions(wloop_t *loop, const char *host, int port, wio_type_e type, wio_side_e side,
                                            const char *interface_name, int fwmark);

// @tcp_server: wioCreateSocket(loop, host, port, WIO_TYPE_TCP, WIO_SERVER_SIDE) -> wioSetCallBackAccept -> wioAccept
// @see examples/tcp_echo_server.c
WW_EXPORT wio_t *wloopCreateTcpServer(wloop_t *loop, const char *host, int port, waccept_cb accept_cb);
WW_EXPORT wio_t *wloopCreateTcpServerWithOptions(wloop_t *loop, const char *host, int port, waccept_cb accept_cb,
                                                 const char *interface_name, int fwmark);

// @tcp_client: wioCreateSocket(loop, host, port, WIO_TYPE_TCP, WIO_CLIENT_SIDE) -> wioSetCallBackConnect ->
// wioSetCallBackClose -> wioConnect
// @see examples/nc.c
WW_EXPORT wio_t *wloopCreateTcpClient(wloop_t *loop, const char *host, int port, wconnect_cb connect_cb,
                                      wclose_cb close_cb);

// @udp_server: wioCreateSocket(loop, host, port, WIO_TYPE_UDP, WIO_SERVER_SIDE)
// @see examples/udp_echo_server.c
WW_EXPORT wio_t *wloopCreateUdpServer(wloop_t *loop, const char *host, int port);
WW_EXPORT wio_t *wloopCreateUdpServerWithOptions(wloop_t *loop, const char *host, int port, const char *interface_name,
                                                 int fwmark);
WW_EXPORT wio_t *wloopCreateUdpServerWithBufferOptions(wloop_t *loop, const char *host, int port,
                                                       const char *interface_name, int fwmark, int send_buffer_size,
                                                       int recv_buffer_size);

// @udp_server: wioCreateSocket(loop, host, port, WIO_TYPE_UDP, WIO_CLIENT_SIDE)
// @see examples/nc.c
WW_EXPORT wio_t *wloopCreateUdpClient(wloop_t *loop, const char *host, int port);

//-----------------reconnect----------------------------------------
#define DEFAULT_RECONNECT_MIN_DELAY     1000  // ms
#define DEFAULT_RECONNECT_MAX_DELAY     60000 // ms
#define DEFAULT_RECONNECT_DELAY_POLICY  2     // exponential
#define DEFAULT_RECONNECT_MAX_RETRY_CNT INFINITE
typedef struct reconn_setting_s
{
    uint32_t min_delay; // ms
    uint32_t max_delay; // ms
    uint32_t cur_delay; // ms
    /*
     * @delay_policy
     * 0: fixed
     * min_delay=3s => 3,3,3...
     * 1: linear
     * min_delay=3s max_delay=10s => 3,6,9,10,10...
     * other: exponential
     * min_delay=3s max_delay=60s delay_policy=2 => 3,6,12,24,48,60,60...
     */
    uint32_t delay_policy;
    uint32_t max_retry_cnt;
    uint32_t cur_retry_cnt;

} reconn_setting_t;

WW_INLINE void reconnSettingInit(reconn_setting_t *reconn)
{
    reconn->min_delay = DEFAULT_RECONNECT_MIN_DELAY;
    reconn->max_delay = DEFAULT_RECONNECT_MAX_DELAY;
    reconn->cur_delay = 0;
    // 1,2,4,8,16,32,60,60...
    reconn->delay_policy  = DEFAULT_RECONNECT_DELAY_POLICY;
    reconn->max_retry_cnt = DEFAULT_RECONNECT_MAX_RETRY_CNT;
    reconn->cur_retry_cnt = 0;
}

WW_INLINE void reconnSettingReset(reconn_setting_t *reconn)
{
    reconn->cur_delay     = 0;
    reconn->cur_retry_cnt = 0;
}

WW_INLINE bool reconnSettingCanRetry(reconn_setting_t *reconn)
{
    ++reconn->cur_retry_cnt;
    return reconn->max_retry_cnt == INFINITE || reconn->cur_retry_cnt < reconn->max_retry_cnt;
}

WW_INLINE uint32_t reconnSettingCalcDelay(reconn_setting_t *reconn)
{
    if (reconn->delay_policy == 0)
    {
        // fixed
        reconn->cur_delay = reconn->min_delay;
    }
    else if (reconn->delay_policy == 1)
    {
        // linear
        reconn->cur_delay += reconn->min_delay;
    }
    else
    {
        // exponential
        reconn->cur_delay *= reconn->delay_policy;
    }
    reconn->cur_delay = max(reconn->cur_delay, reconn->min_delay);
    reconn->cur_delay = min(reconn->cur_delay, reconn->max_delay);
    return reconn->cur_delay;
}

//-----------------LoadBalance-------------------------------------
typedef enum
{
    LB_RoundRobin,
    LB_Random,
    LB_LeastConnections,
    LB_IpHash,
    LB_UrlHash,
} load_balance_e;

#endif // WW_LOOP_H_
