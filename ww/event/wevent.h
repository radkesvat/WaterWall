#ifndef WW_EVENT_H_
#define WW_EVENT_H_

#include "iowatcher.h"
#include "wloop.h"

#include "hbuf.h"
#include "wmutex.h"

#include "array.h"
#include "buffer_pool.h"
#include "heap.h"
#include "list.h"
#include "queue.h"
#ifdef OS_WIN
#include <mswsock.h>
#endif

// #define WLOOP_READ_BUFSIZE          (1U << 15)  // 32K
#define READ_BUFSIZE_HIGH_WATER  (1U << 20) // 1M
#define WRITE_BUFSIZE_HIGH_WATER (1U << 23) // 8M
#define MAX_WRITE_BUFSIZE        (1U << 24) // 16M

// wio_read_flags
#define WIO_READ_ONCE         0x1
#define WIO_READ_UNTIL_LENGTH 0x2
#define WIO_READ_UNTIL_DELIM  0x4
#define WIO_READ_WATCH_EOF    0x8

#define WEVENT_FLAGS                                                                                                   \
    unsigned destroy : 1;                                                                                              \
    unsigned active : 1;                                                                                               \
    unsigned pending : 1;

#define WEVENT_FIELDS                                                                                                  \
    wloop_t         *loop;                                                                                             \
    wevent_type_e    event_type;                                                                                       \
    uint64_t         event_id;                                                                                         \
    wevent_cb        cb;                                                                                               \
    void            *userdata;                                                                                         \
    void            *privdata;                                                                                         \
    struct wevent_s *pending_next;                                                                                     \
    int              priority;                                                                                         \
    WEVENT_FLAGS

// sizeof(struct wevent_s)=64 on x64
struct wevent_s
{
    WEVENT_FIELDS
};

ARRAY_DECL(wio_t *, io_array)
QUEUE_DECL(wevent_t, event_queue)

#ifdef EVENT_IOCP
// Forward declaration to avoid an include cycle with overlapio.h; the concrete
// woverlapped_t layout lives there.
struct woverlapped_s;
#endif

struct wloop_s
{
    uint32_t   flags;
    atomic_int status;
    // Foreign producers only request a stop. The owner observes it at loop checkpoints.
    atomic_bool stop_requested;
    // Changes only at an owner checkpoint or exclusive teardown. Foreign normal
    // posts read it under custom_events_mutex; owner-local APIs read it directly.
    bool        normal_admission_open;
    uint64_t    start_ms;     // ms
    uint64_t    start_hrtime; // us
    uint64_t    end_hrtime;
    uint64_t    cur_hrtime;
    uint64_t    cur_time;    // s
    uint64_t    cur_time_ms; // ms
    uint64_t    cur_time_us; // us
    uint64_t    loop_cnt;
    long        pid;
    long        wid;
    void       *userdata;
    // private:
    //  events
    uint32_t intern_nevents;
    uint32_t nactives;
    uint32_t npendings;
    // Owner-local deferred wakeups: new work and the captured FIFO prefix.
    struct list_head deferred;
    struct list_head deferred_ready;
    atomic_long      deferred_owner_tid;
    bool             worker_owned; // Set before publication by wloopCreateWorker().
    // Owner-local binding installed with message admission and cleared before
    // queue/loop detachment. Its gate closes before raw-event admission.
    struct worker_s *message_owner;
    // One-shot owner request. Standalone loops do not need a worker or a dispatcher.
    void (*on_boundary)(wloop_t *loop);
    // pendings: with priority as array.index
    wevent_t *pendings[WEVENT_PRIORITY_SIZE];
    // idles
    struct list_head idles;
    uint32_t         nidles;
    // timers
    struct heap      timers;     // monotonic time
    struct heap      realtimers; // realtime
    struct list_head quiesced_timers;
    uint32_t         ntimers;
    /* Optional worker-owned pool for timeout records. Installed
     * before use and kept alive until this loop has released every timer. */
    generic_pool_t *timer_pool;
    // ios: with fd as array.index
    struct io_array ios;
    uint32_t        nios;
    // Owner-only FIFO. Each terminal WIO holds its descriptor and allocation until notification returns.
    wio_t *closing_head;
    wio_t *closing_tail;
    // Worker-owned buffer pool used by this loop's I/O handles.
    buffer_pool_t *bufpool;
    void          *iowatcher;
#ifdef EVENT_IOCP
    // Native IOCP loop-wide accounting. Used by loop shutdown to drain kernel
    // references before freeing memory, and by tests to assert a clean baseline.
    uint32_t iocp_live_operations;   // records still referenced by the kernel or dispatch
    uint32_t iocp_posted_operations; // records currently posted to the kernel
#endif
    // custom_events
    // custom_events_mutex serializes normal posts with owner admission closure and
    // protects both queues, wake state, and the dispatch handoff. After the
    // handoff, producers cannot modify the owner-local wake watcher.
    // wakeup_pending means that one readiness notification is armed for the
    // loop; it is not a count of queued events.
    int         eventfds[2];
    bool        wakeup_pending;
    bool        wake_reader_registered;
    bool        control_admission_open;
    bool        dispatch_started;
    event_queue custom_events;
    event_queue control_events;
    wmutex_t custom_events_mutex;
};

uint64_t wloopGetNextEventID(void);

struct widle_s
{
    WEVENT_FIELDS
    uint32_t repeat;
    // private:
    struct list_node node;
};

/* Pooled timers retain their owner pool through pending/deferred release.
 * All timer storage uses the ordinary WaterWall allocation family. */
#define WTIMER_FIELDS                                                                                                  \
    WEVENT_FIELDS                                                                                                      \
    uint32_t         repeat;                                                                                           \
    uint64_t         next_timeout;                                                                                     \
    struct heap_node node;                                                                                             \
    struct list_node quiesced_node;                                                                                    \
    generic_pool_t  *allocation_pool;                                                                                  \
    unsigned         quiesced : 1;                                                                                     \
    unsigned         pending_reset : 1;                                                                                \
    unsigned         exact_deadline : 1;

struct wtimer_s
{
    WTIMER_FIELDS
};

struct wtimeout_s
{
    WTIMER_FIELDS
    uint32_t timeout;
};

struct wperiod_s
{
    WTIMER_FIELDS
    int8_t minute;
    int8_t hour;
    int8_t day;
    int8_t week;
    int8_t month;
};

QUEUE_DECL(sbuf_t *, write_queue)

struct wio_s
{
    WEVENT_FIELDS
    // flags
    unsigned ready : 1;
    unsigned connected : 1;
    unsigned closed : 1;
    unsigned read_eof : 1;
    unsigned detect_peer_write_shutdown : 1;
    unsigned peer_write_shutdown : 1;
    unsigned accept : 1;
    unsigned connect : 1;
    unsigned connectex : 1; // for ConnectEx/DisconnectEx
    unsigned recv : 1;
    unsigned send : 1;
    unsigned recvfrom : 1;
    unsigned sendto : 1;
    unsigned close : 1;
    unsigned splice_enabled : 1;
    unsigned udp_track_local_address : 1;
#ifdef OS_WIN
    unsigned fd_is_socket : 1; // Capture the native close kind when the descriptor is adopted.
#endif
    unsigned notify_terminal : 1;   // The close owner runs inline when I/O becomes terminal.
    unsigned close_in_progress : 1; // Pins through cancellation, pending notification and descriptor release.
    unsigned borrowed : 1;          // A readiness watcher never owns its external descriptor.
    // public:
    wio_type_e io_type;
    uint32_t   id; // fd cannot be used as unique identifier, so we provide an id
    // Descriptors are stored as int and used as dense-array indexes. Windows
    // SOCKET is unsigned and only documented to fit 32 bits -- not the positive
    // signed range -- so socketToFd() validates the signed range and wioGet()
    // rejects values above WIO_MAX_FD before storing or indexing them. Widen
    // back to SOCKET explicitly at any call taking the handle *by address* --
    // see SO_UPDATE_ACCEPT_CONTEXT in overlapio.c, where the option length is
    // derived from the value's type.
    int       fd;      // Primary descriptor, -1 after close or release without close.
    int       io_slot; // Dense-array membership; retained after releasing the descriptor, never used for I/O.
    int error;
    int events;
    int revents;

    union {
        struct sockaddr *localaddr;
        sockaddr_u      *localaddr_u;
    };
    union {
        struct sockaddr *peeraddr;
        sockaddr_u      *peeraddr_u;
    };
    sockaddr_u udp_local_address; // Destination from the received IP header.
    sockaddr_u udp_reply_address; // Reply-source candidate reported by the backend, or AF_UNSPEC.
#ifdef OS_WIN
    LPFN_WSARECVMSG udp_recvmsg;
#endif

    uint64_t last_read_hrtime;
    uint64_t last_write_hrtime;
    // read
    unsigned int read_flags;
    uint32_t     tcp_read_min_payload; // Minimum ordinary TCP read capacity for this descriptor.
    // write
    struct write_queue write_queue;
    // wrecursive_mutex_t  write_mutex; // lock write and write_queue
    uint32_t write_bufsize;
    uint32_t max_write_bufsize;
    // callbacks
    wread_cb    read_cb;
    wwrite_cb   write_cb;
    wclose_cb   close_cb;
    waccept_cb  accept_cb;
    wconnect_cb connect_cb;
    wio_t      *close_next;
    // timers
    int                   connect_timeout;    // ms
    int                   close_timeout;      // ms
    int                   read_timeout;       // ms
    int                   write_timeout;      // ms
    int                   keepalive_timeout;  // ms
    int                   heartbeat_interval; // ms
    wio_send_heartbeat_fn heartbeat_fn;
    wtimer_t             *connect_timer;
    wtimer_t             *close_timer;
    wtimer_t             *read_timer;
    wtimer_t             *write_timer;
    wtimer_t             *keepalive_timer;
    wtimer_t             *heartbeat_timer;

// private:
#ifdef EVENT_POLL
    int event_index[2]; // for poll
#endif

#ifdef EVENT_IOCP
    // Native IOCP record tracking (replaces the old singleton io->hovlp).
    // Every posted overlapped operation owns one woverlapped_t. Records keep this
    // wio_t alive until their completion is dequeued and retired, so a callback
    // that closes/frees the io cannot invalidate an operation the kernel still
    // owns.
    struct woverlapped_s *iocp_posted_head; // doubly linked list: records in the kernel
    struct woverlapped_s *iocp_posted_tail;
    struct woverlapped_s *iocp_completed_head; // FIFO: dequeued, awaiting dispatch
    struct woverlapped_s *iocp_completed_tail;
    struct woverlapped_s *iocp_held_recv;    // one successful receive or EOF awaiting flow-control Resume
    struct woverlapped_s *iocp_send_active;  // sole TCP send, posted or locally dispatching
    uint32_t              iocp_live_records; // records holding this wio_t alive
    uint32_t              iocp_posted_count; // records currently posted to the kernel
    // Listener-private AcceptEx capacity tracking. A transient immediate AcceptEx
    // failure must not permanently retire one of the listener's accept slots, so
    // the live slot count is tracked separately from the loop-wide record
    // counters (which also cover connect/receive/send work) and a bounded backoff
    // timer replenishes whatever is missing.
    uint32_t  iocp_accept_records;        // live AcceptEx records: posted, completed or dispatching
    wtimer_t *iocp_accept_retry_timer;    // one-shot replenishment timer, NULL when none is scheduled
    uint32_t  iocp_accept_retry_attempts; // consecutive failed replenishment rounds (backoff/budget)
    int       iocp_accept_last_error;     // last AcceptEx submission error, published on fatal failure
    unsigned  iocp_associated : 1;        // socket handle is already bound to this loop's IOCP
    unsigned  iocp_read_paused : 1;
#endif
};
/*
 * wio lifeline:
 *
 * fd =>
 * wioGet => pool checkout or released wrapper => wioReady
 *
 * wioRead  => wioAdd(WW_READ) => wioHandleRead
 * wioWrite => wioAdd(WW_WRITE) => wloopInvokeWriteCallback
 * wioClose => wioDone => wioDel(WW_RDWR) => wioSettleCloseBatch
 *
 * wloopStop => wloopDestroy => wioFree => wioTryFinalize
 */
// Acquire an exclusive readiness watcher without taking descriptor ownership.
// Returns NULL on refusal or setup failure. Release a live watcher with wioReleaseNoClose.
wio_t   *wioGetBorrowed(wloop_t *loop, int fd);
bool     wioReady(wio_t *io);
void     wioDone(wio_t *io);
// Admitted operations. Public entry points hold the loop boundary across inline completions.
int wioBackendWriteStream(wio_t *io, sbuf_t *buf, bool more_after);
int wioBackendWriteDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local_addr);
int wioFailWrite(wio_t *io, int result);
// Drain one captured prefix at an owner-loop safe point. A notification may start another close.
void     wioSettleCloseBatch(wloop_t *loop);
uint32_t wioSetNextID(void);
// Retire a freed WIO after notification, pending dispatch and native records. May reclaim io.
void wioTryFinalize(wio_t *io);
// Drop the primary descriptor, leaving external descriptors open.
void wioReleaseFD(wio_t *io);

void wioAcceptCallBack(wio_t *io);
void wioConnectCallBack(wio_t *io);
void wioHandleRead(wio_t *io, sbuf_t *buf);
void wioHandleReadEOF(wio_t *io);
void wioCancelTimers(wio_t *io);
void wioConnectTimeout(wtimer_t *timer);

void wioDelConnectTimer(wio_t *io);
void wioDelCloseTimer(wio_t *io);
void wioDelReadTimer(wio_t *io);
void wioDelWriteTimer(wio_t *io);
void wioDelKeepaliveTimer(wio_t *io);
void wioDelHeartBeatTimer(wio_t *io);

#define EVENT_ENTRY(p) container_of(p, wevent_t, pending_node)
#define IDLE_ENTRY(p)  container_of(p, widle_t, node)
#define TIMER_ENTRY(p) container_of(p, wtimer_t, node)

#define EVENT_ACTIVE(ev)                                                                                               \
    if (! ev->active)                                                                                                  \
    {                                                                                                                  \
        ev->active = 1;                                                                                                \
        ev->loop->nactives++;                                                                                          \
    }

#define EVENT_INACTIVE(ev)                                                                                             \
    if (ev->active)                                                                                                    \
    {                                                                                                                  \
        ev->active = 0;                                                                                                \
        ev->loop->nactives--;                                                                                          \
    }

#define EVENT_PENDING(ev)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (! ev->pending)                                                                                             \
        {                                                                                                              \
            ev->pending = 1;                                                                                           \
            ev->loop->npendings++;                                                                                     \
            wevent_t **phead = &ev->loop->pendings[WEVENT_PRIORITY_INDEX(ev->priority)];                               \
            ev->pending_next = *phead;                                                                                 \
            *phead           = (wevent_t *) ev;                                                                        \
        }                                                                                                              \
    } while (0)

#define EVENT_ADD(loop, ev, cb)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        ev->loop     = loop;                                                                                           \
        ev->event_id = wloopGetNextEventID();                                                                          \
        ev->cb       = (wevent_cb) cb;                                                                                 \
        EVENT_ACTIVE(ev);                                                                                              \
    } while (0)

#define EVENT_DEL(ev)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        EVENT_INACTIVE(ev);                                                                                            \
        if (! ev->pending)                                                                                             \
        {                                                                                                              \
            EVENTLOOP_FREE(ev);                                                                                        \
        }                                                                                                              \
    } while (0)

#define EVENT_RESET(ev)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        ev->destroy = 0;                                                                                               \
        EVENT_ACTIVE(ev);                                                                                              \
    } while (0)

#define EVENT_UNPENDING(ev)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        if (ev->pending)                                                                                               \
        {                                                                                                              \
            ev->pending = 0;                                                                                           \
            ev->loop->npendings--;                                                                                     \
        }                                                                                                              \
    } while (0)

#endif // WW_EVENT_H_
