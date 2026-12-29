#pragma once

#include "wevent.h"

/* Construct a loop permanently bound to its registered worker WID. */
wloop_t *wloopCreateWorker(int flags, buffer_pool_t *pool, long wid);

wio_t *wloopCreateUdpListener(wloop_t *loop, const char *host, int port, const char *interface_name, int fwmark,
                              int send_buffer_size, int recv_buffer_size);

// A datagram was consumed but could not be delivered in full.
enum
{
    kNioReadDropped = -2
};

/* Both posts copy a non-null event and require a live destination loop through submission. */
bool wloopPostEvent(wloop_t *loop, wevent_t *ev);
/* Cleanup roots accepted here are drained before the worker publishes Quiesced. */
bool wloopPostControlEvent(wloop_t *loop, wevent_t *ev);
/* Prepare the control wake transport under exclusive startup ownership, with
 * the loop's worker pools available and before dispatch or producer handoff. */
bool wloopPrepareWakeup(wloop_t *loop);
/* Owner-side dispatch after consuming the control wake transport. */
void wloopDispatchWakeup(wloop_t *loop);

/* Deferred socket operations resolve their original descriptor slot and WIO ID on dispatch. */
wevent_t wioMakeDeferredEvent(const wio_t *io, wevent_cb cb);
wio_t   *wioResolveDeferredEvent(const wevent_t *ev);

/* Recognize the loop's wake reader, including during initial read registration. */
bool wloopIOIsWakeReader(const wio_t *io);

typedef void (*wloop_callback_root_cb)(void *context);

/* Keep the target loop alive through exit. Nested callbacks restore the
 * caller's exact authority. Only the outer return can run the dispatcher and
 * a control-only exit cannot start normal service. Context may be NULL.
 * The caller must establish open admission on the target loop before
 * invoking a normal callback, including a synchronous write callback. */
void wloopInvokeNormalCallback(wloop_t *loop, wloop_callback_root_cb cb, void *context);
void wloopInvokeControlCallback(wloop_t *loop, wloop_callback_root_cb cb, void *context);
/* Require a valid WIO. A NULL write callback is an ordinary no-op. */
void wloopInvokeWriteCallback(wio_t *io);

/* A synchronous write, direct traversal or cleanup can outlive a nested
 * callback. Save its loop independently of anything the callback can free. */
void wloopEnterOperation(void);
/* A lifecycle hook without an attached loop still owes one leave. */
void wloopLeaveOperation(wloop_t *loop);
void wloopRequestBoundary(wloop_t *loop);

static inline sbuf_t *wioGetTcpReadBuffer(wio_t *io)
{
    assert(io->io_type == WIO_TYPE_TCP);
    buffer_pool_t *pool = io->loop->bufpool;
    if (io->splice_enabled)
        return bufferpoolGetLargeBuffer(pool);
    // A WIO may carry a threshold from a larger pool after a loop transfer.
    const uint32_t limit = bufferpoolGetLargeBufferSize(pool);
    return bufferpoolGetBestFit(pool, min(io->tcp_read_min_payload, limit), bufferpoolGetLargeBufferPadding(pool));
}

/* Call after a successful receive, before any callback can close/reuse the WIO
 * or start the next read. Capacity is the payload length offered to the OS. */
static inline void wioUpdateTcpReadCapacity(wio_t *io, uint32_t received, uint32_t capacity)
{
    assert(io->io_type == WIO_TYPE_TCP);
    assert(capacity > 0 && received <= capacity);
    if (! io->splice_enabled && received == capacity)
        io->tcp_read_min_payload = capacity < bufferpoolGetLargeBufferSize(io->loop->bufpool) ? capacity + 1 : capacity;
}

#ifdef WW_EVENT_MEMORY_TEST_SEAM
/* Reproduce the exact due one-shot state after heap removal and before pending
 * dispatch, so raw-loop destruction can verify its reclamation route. */
void wtimerTestMakePendingOneShot(wtimer_t *timer);
/* Drive one expiry and reclaim the one-shot without refreshing the test
 * clock or running unrelated timers and deferred work. */
void wtimerTestDispatchOneShot(wtimer_t *timer);
#endif

#ifdef WW_IDLE_TABLE_TEST_SEAM
/* Dispatch a repeating timer through the pending queue without refreshing the test clock. */
void wtimerTestDispatchRepeating(wtimer_t *timer);
#endif
