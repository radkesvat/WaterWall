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

/* Low-level checkout for the runtime and standalone raw pools. Chain
 * callers always get their pool family and slot count together below. */
static inline line_t *lineCheckout(wid_t current, generic_pool_t **pools, wid_t wid, uint16_t slot_count)
{
    const size_t state_offset = lineStateOffset(slot_count);
    assert(slot_count <= kMaxChainLen && state_offset <= genericpoolGetItemSize(pools[current]));
    line_t *l = genericpoolGetItem(pools[current]);

    *l = (line_t) {
        .allocation_refs = 1,
        .wid             = wid,
        .lifetime_holds  = 1,
        .slot_count      = slot_count,
        .slot_bytes      = (uint32_t) (state_offset - sizeof(line_t)),
        .pools           = pools,

        // Port setters need a default address family.
        .routing_context.src_ctx.ip_address.type  = IPADDR_TYPE_V4,
        .routing_context.dest_ctx.ip_address.type = IPADDR_TYPE_V4,
    };

    // Install both self-references only after the allocation has its final address.
    l->default_budget.limits = (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = kLinePayloadLimit};
    for (unsigned up = 0; up < 2; ++up)
    {
        l->directions[up].budget  = &l->default_budget;
        l->directions[up].ceiling = SIZE_MAX;
    }

    // Zero is a fresh slot, including on pool reuse.
    memoryZero(l->slot_storage, genericpoolGetItemSize(pools[current]) - offsetof(line_t, slot_storage));

    return l;
}

/* Allocate on the current worker for a possibly different owner. Chain
 * startup also uses this while it has exclusive access to all pools. */
static inline line_t *lineCreateForWorker(wid_t current, tunnel_chain_t *chain, wid_t wid)
{
    line_t *line = lineCheckout(current, chain->line_pools, wid, chain->tunnels.len);
    assert(chain->input_data_limit >= kLinePayloadLimit);
    line->default_budget.limits.charge = chain->input_data_limit;
    return line;
}

static inline line_t *lineCreate(tunnel_chain_t *chain, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    return lineCreateForWorker(wid, chain, wid);
}

/* Register a creator from the allocation's finalized chain on the owner
 * worker before dispatch. Chain-owned packet lines never register a creator. */
void lineRegisterCreator(line_t *line, tunnel_t *owner);

/** Create a normal line and register its creator before the first Init. */
static inline line_t *lineCreateForTunnel(tunnel_t *t, wid_t wid)
{
    line_t *line = lineCreate(tunnelGetChain(t), wid);
    lineRegisterCreator(line, t);
    return line;
}

/* Logical lifetime belongs to the owner. Other callers need exclusive
 * access, including the final releaser after acquiring teardown writes. */
static inline bool lineHasParticipants(const line_t *line)
{
    return line->participant_count != 0;
}

static inline bool lineIsAlive(const line_t *line)
{
    return line->lifetime_holds != 0 || lineHasParticipants(line);
}

/* Owner or exclusive access. This only tests registration. A deadline
 * can already have elapsed before the next admission check or sweep. */
static inline bool lineHasCloseDeadline(const line_t *line)
{
    return line->close_item != NULL;
}

/* Normal slots are indexed by the creator's finalized chain. Two
 * unrelated tunnels can have the same index on different chains. */
static inline bool lineHasNormalSlot(const line_t *line, const tunnel_t *t)
{
    return line->creator && t && t->chain_index < line->slot_count &&
           line->creator->chain->tunnels.tuns[t->chain_index] == t;
}

/* Pure slot check. An active slot can have a parked Finish and an elapsed
 * deadline. Independent callbacks enter via tunnel_wake.h. This query
 * rechecks a slot after a callout that can change its state. */
static inline bool lineCanStartWork(const line_t *line, const tunnel_t *t)
{
    if (line->aborting)
        return false;
    if (line->creator != NULL)
        return lineHasNormalSlot(line, t) && lineSlotPhase(line, t) == kLineSlotActive;
    return line->lifetime_holds != 0 && (! line->is_packet_line || t == NULL || tunnelIsEnabledForLine(t, line));
}

/* The caller must protect the allocation through this increment, e.g.
 * under a registry lock. A foreign caller cannot read owner-local state,
 * even in assertions. This reference grants no permission to start work. */
static inline void lineRetainAllocation(line_t *line)
{
    const uint32_t previous = atomicIncU32Relaxed(&line->allocation_refs);
    if (UNLIKELY(previous == 0 || previous == LINE_ALLOCATION_REFS_MAX))
    {
        printError("lineRetainAllocation: zero or overflowing line reference count");
        abortProgramNow(1);
    }
}

/* Only the owner or a caller with exclusive access may check logical life.
 * A reference keeps the allocation present across callbacks, even after close. */
static inline void lineRef(line_t *line)
{
    if (UNLIKELY(! lineIsAlive(line)))
    {
        printError("lineRef: attempted to reference a dead line");
        abortProgramNow(1);
    }
    lineRetainAllocation(line);
}

/**
 * @brief Release one physical line reference.
 *
 * A final release reclaims the allocation only after logical death.
 * Releasing a live line to zero is a fatal contract violation. The
 * acquire-release decrement publishes teardown writes to the final releaser,
 * which may run on a different thread.
 */
void lineUnref(line_t *line);

/* Discard a raw allocation before creator registration. Other physical
 * references can outlast this hold. Only the dispatcher ends a registered
 * normal line and only chain teardown releases a worker packet line. */
void lineReleaseUnregistered(line_t *line);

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
 * be assigned to another worker. The copy owns all ingress names, including
 * observations on IP addresses. Its destination address and mark are caller-managed.
 */
void lineCopyIngressContext(line_t *const dest, const line_t *const src);

/**
 * @brief Copy routing context and user identity to a newly created companion line.
 *
 * Both lines must be distinct, live normal lines owned by the current worker.
 * The destination must be newly created and unpublished, with no user markers
 * or credentials. Node-local state may already be initialized.
 *
 * Inherits the ingress snapshot, ports, users and selected destination endpoint.
 * Any domain endpoint is independently owned. For an IP destination, preserve
 * an observed name explicitly only when the companion inherits that route.
 * The companion keeps its own mark.
 * The caller selects the final endpoints and protocols
 * before Init. No callback is dispatched and no association is created.
 *
 * Lifetime, pool/worker ownership, tunnel state and dispatch slots remain
 * unchanged. Read preferences, fallback and peer write-shutdown state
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
static inline void *lineGetState(line_t *l, const tunnel_t *t)
{
    return (uint8_t *) l + sizeof(line_t) + l->slot_bytes + t->lstate_offset;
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

static inline void lineMarkFallback(line_t *line)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    line->fallback_mode = true;
}

static inline bool lineIsFallback(const line_t *line)
{
    return line->fallback_mode;
}

/* Ask the listener on this normal line to notice idle EOF during a
 * read hold. Use this setter even if reading has already stopped. */
void lineSetWatchEOFWhilePaused(line_t *line, bool watch);

/* A fallback connector records confirmed peer write shutdown. A tunnel
 * mapping that path may propagate the observation to a companion line
 * or clear it when retiring the fallback branch. */
static inline void lineMarkPeerWriteShutdown(line_t *line)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    line->peer_write_shutdown = true;
}

static inline void lineClearPeerWriteShutdown(line_t *line)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    line->peer_write_shutdown = false;
}

static inline bool lineHasPeerWriteShutdown(const line_t *line)
{
    return line->peer_write_shutdown;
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
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    line->prefer_ordinary_read_upstream = true;
}

static inline void linePreferOrdinaryReadDownstream(line_t *line)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    line->prefer_ordinary_read_downstream = true;
}

static inline void linePreferOrdinaryReadBoth(line_t *line)
{
    linePreferOrdinaryReadUpstream(line);
    linePreferOrdinaryReadDownstream(line);
}

static inline bool linePrefersOrdinaryReadUpstream(const line_t *line)
{
    return line->prefer_ordinary_read_upstream;
}

static inline bool linePrefersOrdinaryReadDownstream(const line_t *line)
{
    return line->prefer_ordinary_read_downstream;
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

/* Commit the exact TCP or UDP choice for this receiver's pending input.
 * Use before publishing a different outgoing transport. An Init with an
 * exact offer, or a single compatible input kind, already has its choice.
 * Transparent relays leave flexible offers open for the next selector. */
void lineResolveInputTransport(tunnel_t *self, line_t *line, uint8_t transport);

/* Select an allowed kind common to the incoming edge and the current
 * destination offer. Zero leaves the edge unchanged. The caller still
 * publishes the outgoing offer after a successful choice. */
WW_MUST_USE uint8_t lineSelectInputTransport(tunnel_t *self, line_t *line, uint8_t allowed);

typedef void (*LineTaskFnWithBuf)(tunnel_t *t, line_t *l, sbuf_t *buf);
typedef void (*LineTaskFnNoBuf)(tunnel_t *t, line_t *l);

/* Bracket a buffered handoff on the owner worker. Queued work waits for
 * the outer operation to return. This only supplies the loop boundary.
 * The caller protects any normal-line slot and transfers the buffer. */
void lineDeliverPayload(line_t *line, LineTaskFnWithBuf fn, tunnel_t *t, sbuf_t *buf);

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
    kLineTaskCancelLineDead,
    /** The participant retired, became transparent or bypassed its packet line. */
    kLineTaskCancelTunnelRetired,
    /** The worker is forcing cleanup during drain. */
    kLineTaskCancelLineAborting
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
 * @brief Queue a no-buffer task on the line's owner worker.
 *
 * Submission is allowed from any thread only while the caller holds an
 * independently synchronized live handle which prevents logical destruction
 * and final reclamation until this function acquires its own reference. A raw
 * pointer or a physical reference alone cannot prevent close.
 * The task is force-queued on the immutable owner WID. It never runs inline,
 * but can join a pending wake before the worker takes its queue snapshot.
 * Each registered normal-line task enters a protected
 * callback for its participant. Death, forced cleanup or retirement of the task's
 * participant cancels delivery. A later sibling/independent-leg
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
 * lineScheduleTask() apply. A zero delay uses the same queue and returns
 * kLineTaskSubmitAcceptedAsync on success. A positive delay called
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

/* Complete a line-bound provider query on its owner worker. The caller
 * holds the allocation and lends the addresses for this call. A result
 * arriving during a traversal is copied for a later protected callback. */
void lineDeliverDnsResult(line_t *line, tunnel_t *owner, LineDnsResolveFn callback, void *userdata, int status,
                          const dns_resolved_addr_t *addrs, size_t count);

/**
 * @brief Resolve a domain on the line's worker while retaining its allocation.
 *
 * Must be called from line->wid. Submission returns ARES_ECANCELLED if
 * tunnelDispatchAdmitCallback(line, t) fails. Completion rechecks admission and
 * releases the reference even when skipping the user's callback due to
 * retirement, ARES_ECANCELLED or ARES_EDESTRUCTION. A cache hit during
 * normal-line dispatch waits for a new owner turn. Keep userdata valid through
 * completion or participant retirement.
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
 * Uses the same participant and completion checks as lineResolveDomainAsync().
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
 * line nor its destroyed line state. A true result proves only logical life.
 * Queued replies waits for the enclosing event callback and its batch.
 * Participation, protocol phase, membership and pending sibling associations may still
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

    const bool alive = lineIsAlive(line);
    lineUnref(line);
    return alive;
}

/**
 * @brief Acquire, hold, and release a temporary line reference around a task.
 *
 * The helper releases its temporary reference before returning. If it returns
 * false, the callback destroyed the line and callers must touch neither the
 * line nor its destroyed line state. A true result proves only logical life.
 * Queued replies waits for the enclosing event callback and its batch.
 * Participation, protocol phase, membership and pending sibling associations may still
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

    const bool alive = lineIsAlive(line);
    lineUnref(line);
    return alive;
}
