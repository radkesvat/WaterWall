#pragma once

/*
 * Defines the connection line object and helpers for line lifetime, state,
 * routing metadata, and worker-thread task scheduling.
 */

#include "wlibc.h"

#include "address_context.h"
#include "generic_pool.h"
#include "global_state.h"
#include "line_types.h"
#include "tunnel.h"
#include "worker.h"

/**
 * @brief Clears all authenticated user markers on the line.
 *
 * This releases line-owned raw credential strings and resets user_count.
 */
void lineClearUsers(line_t *const line);

/**
 * @brief Allocate and initialize a line in a specific worker pool.
 *
 * @param current Worker whose pool is used for allocation.
 * @param pools Per-worker line pools.
 * @param wid Owner worker id written into the line.
 * @return line_t* Initialized line.
 */
static inline line_t *lineCreateForWorker(wid_t current, generic_pool_t **pools, wid_t wid)
{
    line_t *l = genericpoolGetItem(pools[current]);

    *l = (line_t) {.refc                   = 1,
                   .user_auths             = {0},
                   .user_count             = 0,
                   .wid                    = wid,
                   .alive                  = true,
                   .pools                  = pools,
                   .established            = false,
                   .prefer_ordinary_read_u = false,
                   .prefer_ordinary_read_d = false,
                   .fallback_mode          = false,
                   .close_linger_reasons   = 0,
                   // to set a port we need to know the AF family, default v4
                   .routing_context =
                       (routing_context_t) {.dest_ctx = (address_context_t) {.ip_address.type = IPADDR_TYPE_V4},
                                            .src_ctx  = (address_context_t) {.ip_address.type = IPADDR_TYPE_V4},
                                            .local_listener_port = 0}};

    for (size_t word = 0; word < kTunnelMaskWordCount; ++word)
    {
        l->active_tunnels_mask[word] = UINT64_MAX;
    }

    memoryZero((void *) &l->tunnels_line_state[0], genericpoolGetItemSize(pools[current]) - sizeof(line_t));

    return l;
}

/**
 * @brief Creates a new line instance.
 *
 * @param pools Pointer to the array of generic pools. (per WID)
 * @param wid Owner worker id.
 * @return line_t* Pointer to the created line.
 */
static inline line_t *lineCreate(generic_pool_t **pools, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));

    return lineCreateForWorker(wid, pools, wid);
}

/** Create an owned normal line on the calling worker using the tunnel's chain pools. */
static inline line_t *lineCreateForTunnel(tunnel_t *t, wid_t wid)
{
    return lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
}

/**
 * @brief Checks if the line is alive.
 *
 * @param line Pointer to the line.
 * @return true If the line is alive.
 * @return false If the line is not alive.
 */
static inline bool lineIsAlive(const line_t *const line)
{
    return line->alive;
}

/**
 * @brief Release one reference and free the line if the count reaches zero.
 *
 * The decrement publishes all preceding writes to the line. Its acquire
 * semantics let the final releaser observe the release sequence before it inspects
 * logical-death state, tunnel storage, routing metadata, or credentials.
 *
 * @param l Pointer to the line.
 */
void lineUnRefInternal(line_t *l);

/**
 * @brief Acquire one physical line reference.
 *
 * A line reference keeps the underlying allocation memory present, but does
 * not lock line contents, grant cross-thread access, or keep the line logically
 * alive across callbacks.
 *
 * @param line Pointer to the line.
 */
static inline void lineRef(line_t *const line)
{
    assert(line->alive);
    if (UNLIKELY(! line->alive))
    {
        printError("lineRef: attempted to reference a dead line");
        abortProgramNow(1);
    }

    const uint32_t previous = atomicIncU32Relaxed(&line->refc);
    if (UNLIKELY(previous == 0 || previous == LINE_REFC_MAX))
    {
        printError("lineRef: attempted to reference a dead line or line reference count overflow");
        abortProgramNow(1);
    }
}

/**
 * @brief Release one physical line reference.
 *
 * A final release reclaims the allocation only after lineDestroy() has marked
 * the line logically dead. Releasing a live line to zero is a fatal contract
 * violation.
 *
 * @param line Pointer to the line.
 */
static inline void lineUnref(line_t *const line)
{
    lineUnRefInternal(line);
}

/**
 * @brief Mark the line logically dead and release its creator reference.
 *
 * Only the creator may destroy this exact normal line. Its terminal close must
 * do so before returning, even when physical references or detached OS cleanup
 * remain. Borrowers synchronously deliver any owed owner-facing Finish instead.
 * Persistent packet lines are released only by chain teardown.
 *
 * @param l Pointer to the line.
 */
static inline void lineDestroy(line_t *const l)
{
    assert(l->alive);
    if (UNLIKELY(! l->alive))
    {
        printError("lineDestroy: duplicate line destruction or line is not alive");
        abortProgramNow(1);
    }
    l->alive = false;
    lineUnref(l);
}

/**
 * @brief Adds authenticated user marker(s) to the line.
 *
 * Empty or NULL user handles add an anonymous empty handle.
 * Valid user handles are copied into the line. When username/password are also
 * supplied, they are stored on the same auth marker so consumers such as Router
 * can match raw authenticated credentials without a users-table lookup.
 * Credential allocation failure terminates at the memory-manager boundary;
 * this API never returns a partial identity or reports recoverable allocation failure.
 *
 * @param line Pointer to the line.
 * @param user_handle Optional user handle.
 * @param username Optional raw username; duplicated and stored when non-NULL.
 * @param password Optional raw password; duplicated and stored when non-NULL.
 */
void lineAddUser(line_t *const line, const user_handle_t *user_handle, const char *username, const char *password);

/**
 * @brief Add raw authenticated credentials to the line.
 *
 * This is for protocols that authenticated a peer but do not have a
 * user_handle_t from AuthenticationClient. The credentials are stored as a new
 * marker, preserving earlier authentication layers on the same line.
 * Credential allocation failure terminates immediately, as with lineAddUser().
 *
 * @param line Pointer to the line.
 * @param username Optional raw/resolved username; duplicated when non-NULL.
 * @param password Optional raw/resolved password; duplicated when non-NULL.
 */
void lineAddAuthenticatedCredentials(line_t *const line, const char *username, const char *password);

/**
 * @brief Compatibility alias for lineAddAuthenticatedCredentials().
 */
void lineSetAuthenticatedCredentials(line_t *const line, const char *username, const char *password);

/**
 * @brief Copies all user markers from one line to a newly created companion line.
 *
 * The destination line must not already have user markers or credentials.
 * Credential allocation failure terminates immediately, as with lineAddUser().
 *
 * @param dest Destination line.
 * @param src Source line.
 */
void lineCopyUsers(line_t *const dest, const line_t *const src);

/**
 * @brief Copy the source address context, observed peer and listener ports, and user identity.
 *
 * Both arguments must be distinct, live normal lines. The current worker
 * must own the source and have exclusive access to the newly created,
 * unpublished destination with no user markers. The destination may already
 * be assigned to another worker. Its destination address and line mark are caller-managed.
 */
void lineCopyIngressContext(line_t *const dest, const line_t *const src);

/**
 * @brief Copy routing context and user identity to a newly created companion line.
 *
 * Both lines must be distinct, live normal lines owned by the current worker.
 * The destination must be newly created and unpublished, with no user markers
 * or credentials. Node-local state may already be initialized.
 *
 * Copies both address contexts through addresscontextCopy(), the listener/source
 * ports, and all user markers/credentials. Address copying selects the IP or
 * domain endpoint; an observed name attached to an IP needs an explicit private
 * copy when the new role inherits that route. The companion keeps its own mark.
 * The caller selects the final endpoints and protocols
 * before Init. No callback is dispatched and no association is created.
 *
 * Lifetime, pool/worker ownership, established state, tunnel state and bypass
 * mask remain unchanged. Read preferences, fallback and close-linger policy
 * remain the caller's responsibility. Select and register independent line roles
 * before Init; never replace the identity of an already initialized path merely
 * to keep protocol work alive after its original line receives Finish.
 *
 * @param dest Newly created destination line.
 * @param src Source line whose routing context and user identity are inherited.
 */
void lineCopyContext(line_t *const dest, const line_t *const src);

/** Return the line-owned routing mark, or NULL when absent. Reading leaves the mark in place. */
static inline const line_mark_t *lineGetMark(const line_t *line)
{
    assert(line != NULL && lineIsAlive(line));
    return line->has_mark ? &line->mark : NULL;
}

/** Set or replace the mark on a live normal line. An all-zero mark is a present value. */
static inline void lineSetMark(line_t *line, const line_mark_t *mark)
{
    assert(line != NULL && lineIsAlive(line) && ! line->is_packet_line && mark != NULL);
    line->mark     = *mark;
    line->has_mark = true;
}

/** Decode exactly 32 ASCII hexadecimal digits in wire order. Failure leaves the output untouched. */
bool lineMarkParseHex(const char *hex, line_mark_t *out);

/**
 * @brief Returns the latest user handle marker added to the line.
 *
 * @param line Pointer to the line.
 * @return const user_handle_t* Latest stored user handle marker, or NULL if no handle marker was added.
 */
const user_handle_t *lineGetCurrentUser(const line_t *const line);

/**
 * @brief Checks if the line is authenticated.
 *
 * @param line Pointer to the line.
 * @return true If the line is authenticated.
 * @return false If the line is not authenticated.
 */
static inline bool lineIsAuthenticated(line_t *const line)
{
    return line->user_count > 0;
}

/**
 * @brief Get the raw username of the latest credential marker on the line.
 *
 * @param line Pointer to the line.
 * @return const char* Username, or NULL if unknown / not authenticated by raw credentials.
 */
const char *lineGetAuthenticatedUsername(const line_t *const line);

/**
 * @brief Get the raw password of the latest credential marker on the line.
 *
 * @param line Pointer to the line.
 * @return const char* Password, or NULL if unknown / not authenticated by raw credentials.
 */
const char *lineGetAuthenticatedPassword(const line_t *const line);

/**
 * @brief Checks for an exact username match in any authenticated credential marker.
 */
bool lineHasAuthenticatedUsername(const line_t *const line, const char *username);

/**
 * @brief Checks for an exact password match in any authenticated credential marker.
 */
bool lineHasAuthenticatedPassword(const line_t *const line, const char *password);

/**
 * @brief Checks for an exact username/password pair in one authenticated credential marker.
 *
 * username or password may be NULL to act as a wildcard, but at least one should
 * be non-NULL for a meaningful match.
 */
bool lineHasAuthenticatedCredentials(const line_t *const line, const char *username, const char *password);

/**
 * @brief Get the number of authenticated user markers on the line.
 */
static inline uint8_t lineGetUserAuthCount(const line_t *const line)
{
    return line->user_count;
}

/**
 * @brief Get one authenticated user marker by index.
 */
static inline const line_user_auth_t *lineGetUserAuthAt(const line_t *const line, uint8_t index)
{
    assert(index < line->user_count);
    return &line->user_auths[index];
}

/**
 * @brief Retrieves the state of the line for a given tunnel.
 *
 * @param l Pointer to the line.
 * @param t Pointer to the tunnel.
 * @return void* Pointer to the state of the line.
 */
static inline void *lineGetState(line_t *l, tunnel_t *t)
{
    return ((uint8_t *) l->tunnels_line_state) + t->lstate_offset;
}

/**
 * @brief Zeroes a single aligned line-state slot, including its padding, in every build.
 *
 * @param state Start of the 32-byte-aligned slot.
 * @param size Size of the line-state type before rounding.
 */
static inline void lineZeroState(void *state, size_t size)
{
    memoryZeroAligned32(state, tunnelGetCorrectAlignedLineStateSize(size));
}

/**
 * @brief Clears exactly size bytes of line state in Debug builds.
 *
 * @param state Pointer to the state.
 * @param size Size of the state.
 */
static inline void lineClearState(void *state, size_t size)
{
#ifdef DEBUG
    memoryZero(state, size);
#endif
    discard size;
    discard state;
}

/**
 * @brief Get the owner worker id of a line.
 *
 * @param line Line instance.
 * @return wid_t Worker id.
 */
static inline wid_t lineGetWID(const line_t *const line)
{
    return line->wid;
}

/**
 * @brief Whether the calling thread is the event worker that owns this line.
 *
 * This is the affinity question to ask before touching line-owned state: it is
 * true only when the caller is a registered ordinary event worker *and* its WID
 * equals the line owner. Callers without an event-worker context can
 * never pass it, which a raw `lineGetWID(line) == getWID()` comparison cannot
 * guarantee.
 *
 * @param line Line instance.
 * @return true The caller owns the line and may touch its worker-local state.
 * @return false The caller must post to lineGetWID(line) instead.
 */
static inline bool lineIsOnCurrentWorker(const line_t *const line)
{
    return currentThreadOwnsWorker(lineGetWID(line));
}

/**
 * @brief Get the buffer pool that belongs to the line owner worker.
 *
 * @param line Line instance.
 * @return buffer_pool_t* Worker-local buffer pool.
 */
static inline buffer_pool_t *lineGetBufferPool(const line_t *const line)
{
    return getWorkerBufferPool(lineGetWID(line));
}

/**
 * @brief Reuse a buffer using the line's worker buffer pool.
 *
 * @param line Line instance.
 * @param b Buffer to return.
 */
static inline void lineReuseBuffer(const line_t *const line, sbuf_t *b)
{
    bufferpoolReuseBuffer(lineGetBufferPool(line), b);
}

/**
 * @brief Mark a line as established; repeated transport Est notifications are valid.
 *
 * This marker is idempotent. Tunnels must separately guard any local one-time
 * work triggered by Est; the shared marker does not track their notification delivery.
 *
 * @param line Line instance.
 */
static inline void lineMarkEstablished(line_t *const line)
{
    line->established = true;
}

/**
 * @brief Check whether a line is established.
 *
 * @param line Line instance.
 * @return true Line is established.
 * @return false Line is not established.
 */
static inline bool lineIsEstablished(const line_t *const line)
{
    return line->established;
}

static inline void lineMarkFallback(line_t *line)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    line->fallback_mode = true;
}

static inline bool lineIsFallback(const line_t *line)
{
    return line->fallback_mode;
}

typedef enum line_close_linger_reason_e
{
    kLineCloseLingerPeerWriteShutdown = 1U << 1
} line_close_linger_reason_t;

/* Only a fallback connector that detects peer write shutdown originates this
 * request. A tunnel mapping that fallback path may propagate it to a related
 * line, or clear it when retiring the fallback branch. */
static inline void lineRequestCloseLinger(line_t *line, line_close_linger_reason_t reason)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(reason == kLineCloseLingerPeerWriteShutdown);
    line->close_linger_reasons |= (uint8_t) reason;
}

static inline void lineClearCloseLinger(line_t *line, line_close_linger_reason_t reason)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(reason == kLineCloseLingerPeerWriteShutdown);
    line->close_linger_reasons &= (uint8_t) ~reason;
}

static inline bool lineHasCloseLingerReason(const line_t *line, line_close_linger_reason_t reason)
{
    assert(reason == kLineCloseLingerPeerWriteShutdown);
    return (line->close_linger_reasons & (uint8_t) reason) != 0;
}

static inline bool lineShouldLingerOnClose(const line_t *line)
{
    return lineHasCloseLingerReason(line, kLineCloseLingerPeerWriteShutdown);
}

/**
 * Prefer ordinary source reads producing upstream/downstream payload on this
 * exact line. Owner-worker requests are idempotent and last until line teardown;
 * no caller may clear another node's preference. They do not change already
 * delivered buffers or propagate to associated lines. Splice-capable nodes must
 * still accept both representations. Adapters observe these flags at their next
 * read-start, receive, or payload/write boundary, not synchronously here.
 */
static inline void linePreferOrdinaryReadUpstream(line_t *line)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    line->prefer_ordinary_read_u = true;
}

static inline void linePreferOrdinaryReadDownstream(line_t *line)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    line->prefer_ordinary_read_d = true;
}

static inline void linePreferOrdinaryReadBoth(line_t *line)
{
    linePreferOrdinaryReadUpstream(line);
    linePreferOrdinaryReadDownstream(line);
}

static inline bool linePrefersOrdinaryReadUpstream(const line_t *line)
{
    return line->prefer_ordinary_read_u;
}

static inline bool linePrefersOrdinaryReadDownstream(const line_t *line)
{
    return line->prefer_ordinary_read_d;
}

/**
 * @brief Access routing metadata attached to a line.
 *
 * @param line Line instance.
 * @return routing_context_t* Routing context.
 */
static inline routing_context_t *lineGetRoutingContext(line_t *const line)
{
    return &line->routing_context;
}

/**
 * @brief Access source address context of a line.
 *
 * @param line Line instance.
 * @return address_context_t* Source address context.
 */
static inline address_context_t *lineGetSourceAddressContext(line_t *const line)
{
    return &line->routing_context.src_ctx;
}

/**
 * @brief Access destination address context of a line.
 *
 * @param line Line instance.
 * @return address_context_t* Destination address context.
 */
static inline address_context_t *lineGetDestinationAddressContext(line_t *const line)
{
    return &line->routing_context.dest_ctx;
}

typedef void (*LineTaskFnWithBuf)(tunnel_t *t, line_t *l, sbuf_t *buf);
typedef void (*LineTaskFnNoBuf)(tunnel_t *t, line_t *l);

/** Terminal reason delivered when an admitted or rejected line task will not execute. */
typedef enum line_task_cancel_reason_e
{
    /** Target WID does not own an ordinary event-worker queue. */
    kLineTaskCancelTargetUnavailable = 0,
    /** Target worker no longer admits normal work or timer setup. */
    kLineTaskCancelAdmissionClosed,
    /** Queue geometry is unrepresentable, or wake publication refused submission. */
    kLineTaskCancelEnqueueFailure,
    /** Worker quiescence settled accepted work before execution. */
    kLineTaskCancelQuiesced = 4,
    /** Detached queue teardown settled the task before execution. */
    kLineTaskCancelTeardown,
    /** The physical line remained present but was logically dead at dispatch. */
    kLineTaskCancelLineDead
} line_task_cancel_reason_e;

/** What the scheduler has proved when a line-task submission function returns. */
typedef enum line_task_submit_result_e
{
    /** Refused; cancellation notification and all scheduler-owned settlement have completed. */
    kLineTaskSubmitRejectedSettled = 0,
    /** Ownership entered an asynchronous queue/setup path; later execution is not guaranteed. */
    kLineTaskSubmitAcceptedAsync,
    /** A non-zero-delay timer was installed synchronously on the line owner worker. */
    kLineTaskSubmitTimerArmed
} line_task_submit_result_e;

/**
 * @brief Notify a caller that its line task will not execute.
 *
 * Cancellation may be synchronous and re-entrant before the scheduling call
 * returns, or later on the owner worker, submitting thread, or a teardown
 * thread. The scheduler keeps its physical line reference during this call,
 * but @p l may be logically dead and its tunnel line state may already be
 * destroyed. The callback must not assume worker affinity or touch owner-only
 * state without an independent context proof. Quiescence and teardown are
 * terminal ownership settlement and must not restart normal work.
 *
 * @param t Tunnel supplied to the scheduling call.
 * @param l Physically retained target line, which may be logically dead.
 * @param reason Terminal settlement reason which won the cancellation path.
 */
typedef void (*LineTaskCancelFn)(tunnel_t *t, line_t *l, line_task_cancel_reason_e reason);

typedef void (*LineDnsResolveFn)(tunnel_t *t, line_t *l, void *userdata, int status, const char *error,
                                 const dns_resolved_addr_t *addrs, size_t naddrs);

/**
 * @brief Schedule a no-buffer task on the line's next event-loop iteration.
 *
 * Submission is allowed from any thread only while the caller holds an
 * independently synchronized live handle which prevents logical destruction
 * and final reclamation until this function acquires its own reference. A raw
 * pointer, or a physical reference without a logical-life gate, is not enough
 * to race lineDestroy(). The task always executes on the immutable owner WID
 * and is force-queued rather than called inline. Queueing cannot defer an owed
 * owner-facing Finish on this exact normal line. A later sibling/independent-leg
 * notification needs its own still-valid association after the original close.
 *
 * With non-NULL @p on_cancel, exactly one of @p task or @p on_cancel executes.
 * Cancellation may run synchronously before return. A NULL callback deliberately
 * declines notification; internal line/message settlement is still mandatory.
 * The pooled scheduling-record allocator is an invariant/fail-fast facility;
 * recoverable submission failures are reported through the result and callback.
 * The scheduler does not retain @p t independently: runtime/component lifetime
 * must keep that tunnel valid until task-or-cancellation settlement completes.
 *
 * @param line Target line.
 * @param task Task callback.
 * @param t Tunnel argument forwarded to callback.
 * @param on_cancel Optional typed cancellation/settlement callback.
 * @return kLineTaskSubmitAcceptedAsync on admission, or
 *         kLineTaskSubmitRejectedSettled after synchronous cancellation and
 *         scheduler-owned settlement. Immediate submission never reports
 *         kLineTaskSubmitTimerArmed.
 */
WW_MUST_USE line_task_submit_result_e lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                       LineTaskCancelFn on_cancel);

/**
 * @brief Schedule a task with a payload buffer on the line's worker loop.
 *
 * This has the same stable-handle, owner-worker execution, result, cancellation,
 * and exactly-once contract as lineScheduleTask(). Calling transfers @p buf to
 * the scheduler even on synchronous rejection. The task owns it only when the
 * task callback executes. Otherwise the scheduler recycles it only on the owner
 * worker and destroys it on a foreign cleanup thread. Cancellation is
 * notification only and never owns or settles the buffer; it runs while the
 * physical line reference is held and before internal buffer settlement.
 *
 * @param line Target line.
 * @param task Task callback.
 * @param t Tunnel argument forwarded to callback.
 * @param buf Buffer whose ownership always transfers to the scheduler.
 * @param on_cancel Optional typed cancellation/settlement callback.
 * @return kLineTaskSubmitAcceptedAsync on admission, or
 *         kLineTaskSubmitRejectedSettled after notification and all internal
 *         settlement. This function never reports kLineTaskSubmitTimerArmed.
 */
WW_MUST_USE line_task_submit_result_e lineScheduleTaskWithBuf(line_t *const line, LineTaskFnWithBuf task, tunnel_t *t,
                                                              sbuf_t *buf, LineTaskCancelFn on_cancel);

/**
 * @brief Schedule a delayed no-buffer task on the line's worker thread.
 *
 * The stable-handle and exactly-one task-or-cancellation rules from
 * lineScheduleTask() apply. delay_ms == 0 is force-queued for a later loop
 * iteration and returns kLineTaskSubmitAcceptedAsync. A positive delay called
 * on the owner worker returns kLineTaskSubmitTimerArmed only after timer
 * installation succeeds. A foreign positive-delay submission returns
 * kLineTaskSubmitAcceptedAsync once owner-side setup is queued. Timer allocation
 * is fail-fast. Admission closure or quiescence can still cancel queued setup;
 * refusal never invokes the task inline. Quiescence/teardown cancels pending
 * work rather than rearming it.
 *
 * Delayed tasks are independent timer submissions; ordering is not guaranteed
 * between multiple delayed tasks, even when they use the same delay. If ordered
 * delivery matters, schedule one drain task and keep the ordered items in a
 * buffer_queue_t or another explicit FIFO owned by the tunnel line state.
 *
 * @param line Target line.
 * @param task Task callback.
 * @param delay_ms Minimum delay before execution.
 * @param t Tunnel argument forwarded to callback.
 * @param on_cancel Optional typed cancellation/settlement callback.
 * @return One of all three line_task_submit_result_e states according to the
 *         synchronous proof described above. AcceptedAsync does not prove that
 *         a timer was armed or that work remains pending when observed.
 */
WW_MUST_USE line_task_submit_result_e lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task,
                                                              uint32_t delay_ms, tunnel_t *t,
                                                              LineTaskCancelFn on_cancel);

/**
 * @brief Schedule a delayed task with a buffer on the line's worker thread.
 *
 * This combines lineScheduleDelayedTask()'s immediate/zero/owner/foreign result
 * rules with lineScheduleTaskWithBuf()'s unconditional buffer transfer and
 * cancellation-before-internal-settlement ordering. Timer allocation is
 * fail-fast; admission refusal never runs @p task early. A NULL cancellation
 * callback suppresses only caller notification, not buffer, line-reference, or
 * record settlement.
 *
 * Delayed tasks are independent timer submissions; ordering is not guaranteed
 * between multiple delayed tasks, even when they use the same delay. If ordered
 * delivery matters, schedule one drain task and keep the ordered items in a
 * buffer_queue_t or another explicit FIFO owned by the tunnel line state.
 *
 * @param line Target line.
 * @param task Task callback.
 * @param delay_ms Minimum delay before execution.
 * @param t Tunnel argument forwarded to callback.
 * @param buf Buffer whose ownership always transfers to the scheduler.
 * @param on_cancel Optional typed cancellation/settlement callback.
 * @return RejectedSettled, AcceptedAsync, or TimerArmed under the same proof
 *         rules as the no-buffer delayed form.
 */
WW_MUST_USE line_task_submit_result_e lineScheduleDelayedTaskWithBuf(line_t *const line, LineTaskFnWithBuf task,
                                                                     uint32_t delay_ms, tunnel_t *t, sbuf_t *buf,
                                                                     LineTaskCancelFn on_cancel);

/**
 * @brief Resolve a domain on the line's worker while retaining its allocation.
 *
 * Must be called from line->wid. The callback runs only if the line is still
 * alive when the DNS result arrives. Resolver cleanup statuses are consumed by
 * this helper after releasing the line reference; no user callback is invoked
 * for ARES_ECANCELLED or ARES_EDESTRUCTION.
 *
 * @param line Target line.
 * @param domain Domain name to resolve.
 * @param cb DNS result callback.
 * @param t Tunnel argument forwarded to callback.
 * @param userdata User argument forwarded to callback.
 * @return ARES_SUCCESS if the request was submitted, otherwise a c-ares error.
 */
int lineResolveDomainAsync(line_t *const line, const char *domain, LineDnsResolveFn cb, tunnel_t *t, void *userdata);

/**
 * @brief Resolve a domain/service pair on the line's worker with a physical reference.
 *
 * Must be called from line->wid. The callback runs only if the line is still
 * alive when the DNS result arrives. Resolver cleanup statuses are consumed by
 * this helper after releasing the line reference; no user callback is invoked
 * for ARES_ECANCELLED or ARES_EDESTRUCTION.
 *
 * @param line Target line.
 * @param domain Domain name to resolve.
 * @param service Optional service name or port string.
 * @param socktype Socket type hint, such as 0, SOCK_STREAM, or SOCK_DGRAM.
 * @param cb DNS result callback.
 * @param t Tunnel argument forwarded to callback.
 * @param userdata User argument forwarded to callback.
 * @return ARES_SUCCESS if the request was submitted, otherwise a c-ares error.
 */
int lineResolveDomainServiceAsync(line_t *const line, const char *domain, const char *service, int socktype,
                                  LineDnsResolveFn cb, tunnel_t *t, void *userdata);

/* Same completion/lifetime guards as lineResolveDomainServiceAsync(), using
 * the supplied owner-worker resolver. NULL preserves the native worker path. */
int lineResolveDomainOnResolverAsync(line_t *const line, dns_resolver_t *resolver, const char *domain,
                                     const char *service, int socktype, LineDnsResolveFn cb, tunnel_t *t,
                                     void *userdata);
/* Same guarded completion; family is AF_UNSPEC, AF_INET, or AF_INET6. */
int lineResolveDomainOnResolverFamilyAsync(line_t *const line, dns_resolver_t *resolver, const char *domain,
                                           const char *service, int socktype, int family, LineDnsResolveFn cb,
                                           tunnel_t *t, void *userdata);

/**
 * @brief Acquire, hold, and release a temporary line reference around a task.
 *
 * The helper releases its temporary reference before returning. If it returns
 * false, the callback destroyed the line and callers must touch neither the
 * line nor its destroyed line state. A true result proves only logical life;
 * bypass, protocol phase, membership and pending sibling associations may still
 * have changed. Remove a local validity check only if every reachable retirement
 * of that exact state also kills this exact line before the callback returns.
 *
 * @param line Target line.
 * @param task Callback to execute.
 * @param t Tunnel argument.
 * @return true Line remains alive after callback.
 * @return false Line was destroyed during callback.
 */
static inline bool lineCallWithRef(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t)
{
    lineRef(line);
    task(t, line);

    if (! lineIsAlive(line))
    {
        lineUnref(line);
        return false;
    }
    lineUnref(line);
    return true;
}

/**
 * @brief Acquire, hold, and release a temporary line reference around a task.
 *
 * The helper releases its temporary reference before returning. If it returns
 * false, the callback destroyed the line and callers must touch neither the
 * line nor its destroyed line state. A true result proves only logical life;
 * bypass, protocol phase, membership and pending sibling associations may still
 * have changed. Remove a local validity check only if every reachable retirement
 * of that exact state also kills this exact line before the callback returns.
 *
 * @param line Target line.
 * @param task Callback to execute.
 * @param t Tunnel argument.
 * @param buf Buffer argument.
 * @return true Line remains alive after callback.
 * @return false Line was destroyed during callback.
 */
static inline bool lineCallWithRefWithBuf(line_t *const line, LineTaskFnWithBuf task, tunnel_t *t, sbuf_t *buf)
{
    lineRef(line);
    task(t, line, buf);

    if (! lineIsAlive(line))
    {
        lineUnref(line);
        return false;
    }
    lineUnref(line);
    return true;
}
