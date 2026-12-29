#include "line.h"
#include "line_task_internal.h"
#include "node_layer_solver.h"
#include "tunnel_dispatch.h"
#include "tunnel_route_internal.h"

#include "loggers/internal_logger.h"
#include "wloop_internal.h"
#include "worker_messages_internal.h"

/* Only consecutive undecided edges belong to this choice. Stop at the
 * previous exact selection, particularly at a framing conversion. */
static void resolveFlexibleEdges(line_t *line, tunnel_t *receiver, uint8_t choice)
{
    while (receiver != line->creator)
    {
        uint8_t *edge = &line->slot_storage[line->slot_count + receiver->chain_index];
        if (*edge != kAddressContextTransportBoth)
            break;
        *edge    = choice;
        receiver = lineNeighbor(line, receiver, false);
    }
}

void lineCaptureInputTransport(line_t *line, tunnel_t *receiver)
{
    const uint8_t offer = addresscontextGetTransportOffer(lineGetDestinationAddressContext(line));
    line->slot_storage[line->slot_count + receiver->chain_index] = offer;
    if (offer != kAddressContextTransportBoth)
        return;

    /* A fixed input side is already unambiguous. For example, an
     * UdpOverTcpServer can publish UDP inside its own TCP Init. */
    const unsigned kinds = nodeLayerDeclaredL4Kinds(receiver->node, kTunnelLayerSidePrev);
    if (kinds == (kNodeLayer4Stream & kNodeLayer4QualifierMask))
        resolveFlexibleEdges(line, receiver, kAddressContextTransportTcp);
    else if (kinds == (kNodeLayer4Datagram & kNodeLayer4QualifierMask))
        resolveFlexibleEdges(line, receiver, kAddressContextTransportUdp);
}

void lineResolveInputTransport(tunnel_t *self, line_t *line, uint8_t transport)
{
    assert(! line->is_packet_line && lineIsOnCurrentWorker(line) && lineTunnelIsAttached(line, self));
    assert(transport == kAddressContextTransportTcp || transport == kAddressContextTransportUdp);
    assert(lineInputTransport(line, self, true) == transport ||
           lineInputTransport(line, self, true) == kAddressContextTransportBoth);
    resolveFlexibleEdges(line, self, transport);
}

uint8_t lineSelectInputTransport(tunnel_t *self, line_t *line, uint8_t allowed)
{
    assert(! line->is_packet_line && lineIsOnCurrentWorker(line) && lineTunnelIsAttached(line, self));
    const uint8_t offer  = addresscontextGetTransportOffer(lineGetDestinationAddressContext(line));
    const uint8_t choice = addresscontextChooseTransport(lineInputTransport(line, self, true) & offer, allowed);
    if (choice != 0)
        resolveFlexibleEdges(line, self, choice);
    return choice;
}

static void lineFreeCredentialString(char **value, bool secret)
{
    if (*value == NULL)
    {
        return;
    }

    if (secret)
    {
        /* Ordinary clearing is intentional; secure erasure is not required here. */
        memoryZero(*value, stringLength(*value));
    }
    memoryFree(*value);
    *value = NULL;
}

static void lineAuthEntryDestroy(line_user_auth_t *entry)
{
    if (entry->has_credentials)
    {
        lineFreeCredentialString(&entry->credentials.username, false);
        lineFreeCredentialString(&entry->credentials.password, true);
    }

    memoryZero(entry, sizeof(*entry));
}

static void lineEnsureAuthCapacity(const line_t *const line, uint8_t needed)
{
    if (LIKELY(line->user_count <= kLineMaxUsers && needed <= kLineMaxUsers - line->user_count))
    {
        return;
    }

    LOGF("Line: too many users added to line; maximum is %u", (unsigned int) kLineMaxUsers);
    abortProgramNow(1);
}

static void lineAddAuthEntry(line_t *const line, const user_handle_t *user_handle, bool add_handle,
                             const char *username, const char *password)
{
    /* Credential copies are deliberately fail-fast. These void APIs must never
     * return with incomplete identity; callers need no allocation-error rollback.
     * Legitimately absent fields remain valid and are not duplicated. */
    line_user_auth_t *entry = &line->user_auths[line->user_count];

    *entry = (line_user_auth_t) {0};
    if (add_handle)
    {
        entry->has_handle = true;
        entry->handle     = userHandleEmpty();
        if (userHandleIsValid(user_handle))
        {
            entry->handle = *user_handle;
        }
    }

    entry->has_credentials = username != NULL || password != NULL;
    if (entry->has_credentials)
    {
        if (username != NULL)
        {
            entry->credentials.username = stringDuplicate(username);
        }
        if (password != NULL)
        {
            entry->credentials.password = stringDuplicate(password);
        }
    }
    line->user_count += 1;
}

static bool lineCredentialValueMatches(const char *stored, const char *expected)
{
    return expected == NULL || (stored != NULL && stringCompare(stored, expected) == 0);
}

void lineAddUser(line_t *const line, const user_handle_t *user_handle, const char *username, const char *password)
{
    bool has_credentials = username != NULL || password != NULL;
    bool add_handle      = userHandleIsValid(user_handle) || ! has_credentials;

    assert(line != NULL);

    lineEnsureAuthCapacity(line, 1);
    lineAddAuthEntry(line, user_handle, add_handle, username, password);
}

void lineAddAuthenticatedCredentials(line_t *const line, const char *username, const char *password)
{
    assert(line != NULL);

    if (username == NULL && password == NULL)
    {
        return;
    }

    lineEnsureAuthCapacity(line, 1);
    lineAddAuthEntry(line, NULL, false, username, password);
}

void lineCopyUsers(line_t *const dest, const line_t *const src)
{
    assert(dest != NULL);
    assert(src != NULL);

    if (dest == src)
    {
        return;
    }

    if (UNLIKELY(dest->user_count != 0))
    {
        LOGF("Line: attempted to copy users into a line that already has user markers or credentials");
        abortProgramNow(1);
        return;
    }

    lineEnsureAuthCapacity(dest, src->user_count);

    for (uint8_t i = 0; i < src->user_count; ++i)
    {
        const line_user_auth_t *src_entry = &src->user_auths[i];

        lineAddAuthEntry(dest,
                         &src_entry->handle,
                         src_entry->has_handle,
                         src_entry->has_credentials ? src_entry->credentials.username : NULL,
                         src_entry->has_credentials ? src_entry->credentials.password : NULL);
    }
}

void lineCopyIngressContext(line_t *const dest, const line_t *const src)
{
    assert(dest != NULL && src != NULL && dest != src);
    assert(lineIsOnCurrentWorker(src));
    assert(lineIsAlive(dest) && lineIsAlive(src));
    assert(dest->user_count == 0);

    routing_context_t       *destination = &dest->routing_context;
    const routing_context_t *source      = &src->routing_context;
    /* A companion can outlive both a borrowed callback name and an
     * observed name on a numeric source. Preserve its resolution state. */
    addresscontextReset(&destination->src_ctx);
    destination->src_ctx             = addresscontextSnapshot(&source->src_ctx);
    destination->local_listener_port = source->local_listener_port;
    destination->peer_source_port    = source->peer_source_port;
    lineCopyUsers(dest, src);
}

void lineCopyContext(line_t *const dest, const line_t *const src)
{
    assert(dest != NULL && lineIsOnCurrentWorker(dest));
    lineCopyIngressContext(dest, src);
    const address_context_t *source      = &src->routing_context.dest_ctx;
    address_context_t       *destination = &dest->routing_context.dest_ctx;
    if (! source->type_ip && source->domain_constant)
    {
        addresscontextReset(destination);
        *destination = addresscontextSnapshot(source);
    }
    else
        addresscontextCopy(destination, source);
}

bool lineMarkParseHex(const char *hex, line_mark_t *out)
{
    assert(hex != NULL && out != NULL);
    line_mark_t mark;
    if (! asciiHexDecodeBytes((const uint8_t *) hex, stringLength(hex), mark.bytes, sizeof(mark.bytes)))
        return false;
    *out = mark;
    return true;
}

void lineClearUsers(line_t *const line)
{
    if (line == NULL)
    {
        return;
    }

    for (uint8_t i = 0; i < line->user_count; ++i)
    {
        lineAuthEntryDestroy(&line->user_auths[i]);
    }
    line->user_count = 0;
}

void lineReleaseUnregistered(line_t *line)
{
    if (UNLIKELY(line->creator != NULL || line->lifetime_holds != 1 || lineHasParticipants(line)))
    {
        LOGF("lineReleaseUnregistered: expected a raw allocation or idle worker packet line with its sole lifetime "
             "hold");
        abortProgramNow(1);
    }
    line->lifetime_holds = 0;
    lineUnref(line);
}

void lineUnref(line_t *l)
{
    /*
     * Reference-count publication is the lifetime edge for a line.  In
     * particular, the owner may zero tunnel state and end logical life on
     * one thread, release 2 -> 1, and leave a foreign refusal-cleanup thread
     * to release 1 -> 0 and reclaim the allocation.  Every decrement therefore
     * publishes preceding line writes; the final releaser acquires the release
     * sequence before inspecting any non-atomic line state.
     */
    const uint32_t previous = atomicDecU32Explicit(&l->allocation_refs, memory_order_acq_rel);
    if (UNLIKELY(previous == 0))
    {
        LOGF("lineUnref: line reference count underflow");
        abortProgramNow(1);
    }
    if (previous > 1)
    {
        return;
    }
    if (UNLIKELY(lineIsAlive(l)))
    {
        LOGF("lineUnref: line reclaimed while still logically alive");
        abortProgramNow(1);
    }
    assert(! l->dispatch_queue && ! l->dispatch_link.next && ! l->dispatch_link.prev && ! l->servicing);
    assert(lineRunnableEventCount(l) == 0 && l->backlog_count == 0 && l->close_item == NULL &&
           l->selected_route == NULL && l->pending_init == NULL && l->default_budget.used.charge == 0 &&
           l->directions[0].queued.charge == 0 && l->directions[1].queued.charge == 0 && ! l->blocked_inputs);

    assert(l->progress_slots.next == NULL || list_empty(&l->progress_slots));

    /* Every line pool in a chain has one item geometry and one shared master.
     * Pool zero is therefore stable allocator metadata even when the line's
     * routing owner differs. It also avoids indexing by pseudo/invalid TLS. */
    generic_pool_t *const provenance_pool = l->pools[0];
    // Phase bytes survive retirement. Transport, dispatch slots and protocol storage must be clear.
    debugAssertZeroBuf(l->slot_storage + l->slot_count,
                       genericpoolGetItemSize(provenance_pool) - offsetof(line_t, slot_storage) - l->slot_count);

    addresscontextReset(&l->routing_context.src_ctx);
    addresscontextReset(&l->routing_context.dest_ctx);
    lineClearUsers(l);

    worker_t *current = tryGetCurrentWorker();
    if (current != NULL && current->wid == l->wid)
    {
        genericpoolReuseItem(l->pools[current->wid], l);
        return;
    }

    /* Refusal cleanup can run synchronously on an lwIP/device/plain thread or
     * on the event worker that attempted a cross-worker admission. Neither may
     * mutate the allocation owner's worker-local pool, so return through the
     * pool family's thread-safe master instead. */
    genericpoolReuseItemShared(provenance_pool, l);
}

const user_handle_t *lineGetCurrentUser(const line_t *const line)
{
    assert(line != NULL);

    for (uint8_t i = line->user_count; i > 0; --i)
    {
        const line_user_auth_t *entry = &line->user_auths[i - 1U];
        if (entry->has_handle)
        {
            return &entry->handle;
        }
    }

    return NULL;
}

const char *lineGetAuthenticatedUsername(const line_t *const line)
{
    assert(line != NULL);

    for (uint8_t i = line->user_count; i > 0; --i)
    {
        const line_user_auth_t *entry = &line->user_auths[i - 1U];
        if (entry->has_credentials)
        {
            return entry->credentials.username;
        }
    }

    return NULL;
}

const char *lineGetAuthenticatedPassword(const line_t *const line)
{
    assert(line != NULL);

    for (uint8_t i = line->user_count; i > 0; --i)
    {
        const line_user_auth_t *entry = &line->user_auths[i - 1U];
        if (entry->has_credentials)
        {
            return entry->credentials.password;
        }
    }

    return NULL;
}

bool lineHasAuthenticatedCredentials(const line_t *const line, const char *username, const char *password)
{
    assert(line != NULL);

    if (username == NULL && password == NULL)
    {
        return false;
    }

    for (uint8_t i = line->user_count; i > 0; --i)
    {
        const line_user_auth_t *entry = &line->user_auths[i - 1U];
        if (! entry->has_credentials)
        {
            continue;
        }
        if (lineCredentialValueMatches(entry->credentials.username, username) &&
            lineCredentialValueMatches(entry->credentials.password, password))
        {
            return true;
        }
    }

    return false;
}

bool lineHasAuthenticatedUsername(const line_t *const line, const char *username)
{
    if (username == NULL)
    {
        return false;
    }
    return lineHasAuthenticatedCredentials(line, username, NULL);
}

bool lineHasAuthenticatedPassword(const line_t *const line, const char *password)
{
    if (password == NULL)
    {
        return false;
    }
    return lineHasAuthenticatedCredentials(line, NULL, password);
}

typedef struct line_dns_resolve_msg_s
{
    LineDnsResolveFn callback;
    tunnel_t        *tunnel;
    line_t          *line;
    void            *userdata;
} line_dns_resolve_msg_t;

static void lineCheckScheduledTaskWorker(const worker_t *worker, const line_t *line)
{
    if (UNLIKELY(worker->wid != lineGetWID(line)))
    {
        LOGF("Worker thread mismatch when running scheduled line task. Expected WID: %u, actual WID: %u",
             lineGetWID(line),
             worker->wid);
        abortProgramNow(1);
    }
}

/* Return the pooled record before any user callback can schedule again.
 * The task still owns its line reference and any transferred buffer. */
static line_task_msg_t takeScheduledTask(void *record)
{
    line_task_msg_t task = *(line_task_msg_t *) record;
    workerMessagePoolRelease(record);
    return task;
}

static void lineReleaseScheduledTaskBuffer(line_t *line, sbuf_t *buf)
{
    if (buf == NULL)
    {
        return;
    }

    /*
     * Cross-thread cleanup: only the owning event worker may push the buffer
     * back into the line's pool. Anyone else (another worker, a device thread,
     * lwIP) destroys it instead of touching a pool it does not own.
     */
    if (lineIsOnCurrentWorker(line))
    {
        lineReuseBuffer(line, buf);
        return;
    }

    sbufDestroy(buf);
}

static line_task_cancel_reason_e lineMapWorkerTaskCancelReason(worker_message_cancel_reason_e reason)
{
    switch (reason)
    {
    case kWorkerMessageCancelTargetUnavailable:
        return kLineTaskCancelTargetUnavailable;
    case kWorkerMessageCancelAdmissionClosed:
        return kLineTaskCancelAdmissionClosed;
    case kWorkerMessageCancelEnqueueFailure:
        return kLineTaskCancelEnqueueFailure;
    case kWorkerMessageCancelQuiesced:
        return kLineTaskCancelQuiesced;
    case kWorkerMessageCancelTeardown:
        return kLineTaskCancelTeardown;
    }

    LOGF("Line: unknown worker-message cancellation reason %d", (int) reason);
    abortProgramNow(1);
}

static void lineSettleCancelledTask(const line_task_msg_t *task, line_task_cancel_reason_e reason)
{
    if (task->on_cancel)
        task->on_cancel(task->tunnel, task->line, reason);
    lineReleaseScheduledTaskBuffer(task->line, task->buf);
    lineUnref(task->line);
}

void lineDeliverPayload(line_t *line, LineTaskFnWithBuf fn, tunnel_t *t, sbuf_t *buf)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    wloop_t *loop = getCurrentWorkerLoop();
    wloopEnterOperation();
    fn(t, line, buf);
    wloopLeaveOperation(loop);
}

static void lineCleanupScheduledTask(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard arg2;
    discard arg3;

    const line_task_msg_t task = takeScheduledTask(arg1);
    lineSettleCancelledTask(&task, lineMapWorkerTaskCancelReason(reason));
}

/* Only registered normal lines have a protocol slot to protect. Raw
 * allocations and worker packet lines keep their own admission rules. */
static bool lineRunOwnerCallback(line_t *line, tunnel_t *owner, TunnelCallbackFn run, void *arg)
{
    if (line->creator)
        return tunnelRunRoot(owner, line, run, arg);
    if (! tunnelDispatchAdmitCallback(line, owner))
        return false;
    run(arg);
    return true;
}

typedef struct line_dns_result_s
{
    line_dns_resolve_msg_t     request;
    int                        status;
    const dns_resolved_addr_t *addrs;
    size_t                     count;
    dns_resolved_addr_t        owned[];
} line_dns_result_t;

static void lineInvokeDnsResult(void *arg)
{
    const line_dns_result_t      *result  = arg;
    const line_dns_resolve_msg_t *request = &result->request;
    request->callback(request->tunnel,
                      request->line,
                      request->userdata,
                      result->status,
                      ares_strerror(result->status),
                      result->addrs,
                      result->count);
}

static void lineReleaseDnsResult(line_dns_result_t *result)
{
    lineUnref(result->request.line);
    memoryFree(result);
}

static void lineCancelDnsResult(void *arg, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard arg2;
    discard arg3;
    discard reason;
    lineReleaseDnsResult(arg);
}

static void lineRunDnsResult(void *worker, void *arg, void *arg2, void *arg3)
{
    discard            arg2;
    discard            arg3;
    line_dns_result_t *result = arg;
    line_t            *line   = result->request.line;
    lineCheckScheduledTaskWorker(worker, line);
    // A force-queued message always starts outside the submitting frame.
    discard tunnelRunRoot(result->request.tunnel, line, lineInvokeDnsResult, result);
    lineReleaseDnsResult(result);
}

void lineDeliverDnsResult(line_t *line, tunnel_t *owner, LineDnsResolveFn callback, void *userdata, int status,
                          const dns_resolved_addr_t *addrs, size_t count)
{
    if (asyncdnsStatusIsShutdown(status))
        return;
    line_dns_result_t result = {.request = {.callback = callback, .tunnel = owner, .line = line, .userdata = userdata},
                                .status  = status,
                                .addrs   = addrs,
                                .count   = count};
    if (! line->creator || tunnelDispatchCanStartRoot(line))
    {
        discard lineRunOwnerCallback(line, owner, lineInvokeDnsResult, &result);
        return;
    }
    if (! tunnelDispatchAdmitCallback(line, owner))
        return;

    // A cache hit can complete during Init. The resolver frees its addresses
    // when this call returns, so a later owner turn needs an independent copy.
    if (count > (SIZE_MAX - sizeof(result)) / sizeof(*addrs))
    {
        tunnelFailLine(owner, line);
        return;
    }
    const size_t       bytes   = count * sizeof(*addrs);
    line_dns_result_t *pending = memoryAllocate(sizeof(result) + bytes);
    *pending                   = result;
    pending->addrs             = count ? pending->owned : NULL;
    if (count)
        memoryCopy(pending->owned, addrs, bytes);
    lineRef(line);
    if (sendWorkerMessageForceQueueRetainOnRefusal(
            lineGetWID(line), lineRunDnsResult, lineCancelDnsResult, pending, NULL, NULL) !=
        kWorkerMessageSubmitAccepted)
    {
        lineReleaseDnsResult(pending);
        tunnelFailLine(owner, line);
    }
}

static void lineDnsResolveResult(void *userdata, int status, const char *error, const dns_resolved_addr_t *addrs,
                                 size_t naddrs)
{
    discard                 error;
    line_dns_resolve_msg_t *msg = userdata;
    lineDeliverDnsResult(msg->line, msg->tunnel, msg->callback, msg->userdata, status, addrs, naddrs);
    lineUnref(msg->line);
    memoryFree(msg);
}

static line_task_cancel_reason_e lineTaskUnavailableReason(const line_t *line)
{
    if (! lineIsAlive(line))
        return kLineTaskCancelLineDead;
    return line->aborting ? kLineTaskCancelLineAborting : kLineTaskCancelTunnelRetired;
}

static void invokeScheduledTask(void *arg)
{
    const line_task_msg_t *task = arg;
    if (task->buffered)
        task->callback.with_buf(task->tunnel, task->line, task->buf);
    else
        task->callback.no_buf(task->tunnel, task->line);
}

static void lineRunScheduledTask(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;
    line_task_msg_t task = takeScheduledTask(arg1);
    lineCheckScheduledTaskWorker(worker, task.line);
    // Keep the worker's captured batch intact while protecting each task's own slot.
    if (lineRunOwnerCallback(task.line, task.tunnel, invokeScheduledTask, &task))
        lineUnref(task.line);
    else
        lineSettleCancelledTask(&task, lineTaskUnavailableReason(task.line));
}

static line_task_submit_result_e lineSubmitTask(line_task_msg_t task, uint32_t delay_ms)
{
    const wid_t target       = lineGetWID(task.line);
    const bool  direct_timer = delay_ms > 0 && currentThreadOwnsWorker(target);
    lineRetainAllocation(task.line);
    line_task_msg_t *record = workerMessagePoolAcquire(sizeof(*record));
    *record                 = task;

    // Zero delay always queues. A refusal can release both record and line before returning.
    const worker_message_submit_result_e result = sendWorkerMessageTimedWithCleanup(
        target, lineRunScheduledTask, lineCleanupScheduledTask, delay_ms, record, NULL, NULL);
    if (result == kWorkerMessageSubmitAccepted)
        return direct_timer ? kLineTaskSubmitTimerArmed : kLineTaskSubmitAcceptedAsync;
    if (result == kWorkerMessageSubmitRejectedCleanupRan)
        return kLineTaskSubmitRejectedSettled;

    LOGF("Line: cleanup-owned worker submission unexpectedly retained caller ownership");
    abortProgramNow(1);
}

line_task_submit_result_e lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                           LineTaskCancelFn on_cancel)
{
    return lineScheduleDelayedTask(line, task, 0, t, on_cancel);
}

line_task_submit_result_e lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                  tunnel_t *t, LineTaskCancelFn on_cancel)
{
    const line_task_msg_t msg = {.line = line, .tunnel = t, .callback.no_buf = task, .on_cancel = on_cancel};
    return lineSubmitTask(msg, delay_ms);
}

line_task_submit_result_e lineScheduleDelayedTaskWithBuf(line_t *line, LineTaskFnWithBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, sbuf_t *buf, LineTaskCancelFn on_cancel)
{
    const line_task_msg_t msg = {
        .line = line, .tunnel = t, .callback.with_buf = task, .buffered = true, .buf = buf, .on_cancel = on_cancel};
    return lineSubmitTask(msg, delay_ms);
}

line_task_submit_result_e lineScheduleTaskWithBuf(line_t *const line, LineTaskFnWithBuf task, tunnel_t *t, sbuf_t *buf,
                                                  LineTaskCancelFn on_cancel)
{
    return lineScheduleDelayedTaskWithBuf(line, task, 0, t, buf, on_cancel);
}

int lineResolveDomainOnResolverFamilyAsync(line_t *const line, dns_resolver_t *resolver, const char *domain,
                                           const char *service, int socktype, int family, LineDnsResolveFn cb,
                                           tunnel_t *t, void *userdata)
{
    if (line == NULL || domain == NULL || domain[0] == '\0' || cb == NULL)
    {
        return ARES_EFORMERR;
    }

    /*
     * Resolution runs on the line's own worker: it submits to that worker's
     * resolver and the completion callback touches line state. Reject a foreign
     * or unregistered caller before taking a line reference, so the rejection
     * needs no unwind and cannot reach another worker's resolver in release
     * builds.
     */
    if (UNLIKELY(! lineIsOnCurrentWorker(line)))
    {
        return ARES_ENOTINITIALIZED;
    }
    if (! tunnelDispatchAdmitCallback(line, t))
        return ARES_ECANCELLED;

    assert(resolver == NULL || resolver->loop == getWorkerLoop(lineGetWID(line)));

    lineRef(line);

    line_dns_resolve_msg_t *msg = memoryAllocate(sizeof(*msg));

    *msg = (line_dns_resolve_msg_t) {
        .callback = cb,
        .tunnel   = t,
        .line     = line,
        .userdata = userdata,
    };

    int rc = resolver != NULL
                 ? asyncdnsResolveFamily(resolver, domain, service, socktype, family, lineDnsResolveResult, msg)
                 : workerResolveDomainServiceFamilyAsync(
                       lineGetWID(line), domain, service, socktype, family, lineDnsResolveResult, msg);
    if (rc != ARES_SUCCESS)
    {
        lineUnref(line);
        memoryFree(msg);
        return rc;
    }

    return ARES_SUCCESS;
}

int lineResolveDomainOnResolverAsync(line_t *const line, dns_resolver_t *resolver, const char *domain,
                                     const char *service, int socktype, LineDnsResolveFn cb, tunnel_t *t,
                                     void *userdata)
{
    return lineResolveDomainOnResolverFamilyAsync(
        line, resolver, domain, service, socktype, AF_UNSPEC, cb, t, userdata);
}

int lineResolveDomainServiceAsync(line_t *const line, const char *domain, const char *service, int socktype,
                                  LineDnsResolveFn cb, tunnel_t *t, void *userdata)
{
    return lineResolveDomainOnResolverAsync(line, NULL, domain, service, socktype, cb, t, userdata);
}

int lineResolveDomainAsync(line_t *const line, const char *domain, LineDnsResolveFn cb, tunnel_t *t, void *userdata)
{
    return lineResolveDomainServiceAsync(line, domain, NULL, 0, cb, t, userdata);
}
