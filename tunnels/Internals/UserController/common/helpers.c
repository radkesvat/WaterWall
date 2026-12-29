#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

void usercontrollerTunnelstateDestroy(usercontroller_tstate_t *ts)
{
    // auth_client_node / auth_client_tunnel are borrowed references owned by the node manager.
    if (ts->worker_states != NULL)
    {
        for (wid_t wid = 0; wid < ts->worker_count; ++wid)
        {
            memoryFree(ts->worker_states[wid].lines);
        }
        memoryFree(ts->worker_states);
    }
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

const char *usercontrollerAdmissionReason(user_admission_result_t result)
{
    switch (result)
    {
    case kUserAdmissionOk:
        return "ok";
    case kUserAdmissionDisabled:
        return "user disabled";
    case kUserAdmissionExpired:
        return "user expired";
    case kUserAdmissionTrafficLimited:
        return "traffic quota reached";
    case kUserAdmissionConnectionLimited:
        return "connection limit reached";
    case kUserAdmissionIpLimited:
        return "ip limit reached";
    case kUserAdmissionInvalid:
    default:
        return "user unavailable";
    }
}

static void usercontrollerLogUserContext(tunnel_t *t, line_t *l, const usercontroller_lstate_t *ls, const char *action,
                                         const char *reason)
{
    usercontroller_tstate_t *ts = tunnelGetState(t);

    if (! ts->verbose || ls == NULL)
    {
        LOGW("UserController: %s: %s", action, reason != NULL ? reason : "unknown");
        return;
    }

    if (! userHandleIsValid(&ls->handle))
    {
        LOGW("UserController: %s on worker %d: %s (invalid user handle: user-id=%" PRIu64 ", generation=%" PRIu64
             ", ip-key-type=%u)",
             action,
             workerWIDForLog(l != NULL ? lineGetWID(l) : getWID()),
             reason != NULL ? reason : "unknown",
             ls->handle.user_id,
             ls->handle.generation,
             (unsigned int) ls->ip_key.type);
        return;
    }

    LOGW("UserController: %s on worker %d: %s (user-id=%" PRIu64 ", generation=%" PRIu64 ", ip-key-type=%u)",
         action,
         workerWIDForLog(l != NULL ? lineGetWID(l) : getWID()),
         reason != NULL ? reason : "unknown",
         ls->handle.user_id,
         ls->handle.generation,
         (unsigned int) ls->ip_key.type);
}

void usercontrollerLogAdmissionRejected(tunnel_t *t, line_t *l, const usercontroller_lstate_t *ls,
                                        user_admission_result_t result)
{
    usercontrollerLogUserContext(t, l, ls, "rejected new connection", usercontrollerAdmissionReason(result));
}

void usercontrollerLogActiveClose(tunnel_t *t, line_t *l, const usercontroller_lstate_t *ls, const char *reason)
{
    usercontrollerLogUserContext(t, l, ls, "closing active connection", reason);
}

uint64_t usercontrollerLocalTimeMS(void)
{
    return getHRTimeUs() / 1000ULL;
}

// Convert the connecting peer's IP into the lwIP-independent key the user object uses for IP-count
// limits. Leaves *out as a "no IP" key when the line has no usable source IP.
void usercontrollerBuildIpKey(line_t *l, user_ip_key_t *out)
{
    memoryZero(out, sizeof(*out));

    const address_context_t *src = lineGetSourceAddressContext(l);
    if (! addresscontextIsIp(src))
    {
        return;
    }

    const ip_addr_t *ip = &src->ip_address;
    if (ip->type == IPADDR_TYPE_V4)
    {
        out->type = 4;
        memoryCopy(out->bytes, &ip->u_addr.ip4.addr, sizeof(ip->u_addr.ip4.addr));
    }
    else
    {
        out->type = 6;
        memoryCopy(out->bytes, ip->u_addr.ip6.addr, sizeof(ip->u_addr.ip6.addr));
    }
}

static usercontroller_worker_state_t *usercontrollerGetWorkerState(tunnel_t *t, wid_t wid)
{
    usercontroller_tstate_t *ts = tunnelGetState(t);
    if (UNLIKELY(ts->worker_states == NULL || wid >= ts->worker_count))
    {
        return NULL;
    }

    return &ts->worker_states[wid];
}

static bool usercontrollerWorkerReserveLine(usercontroller_worker_state_t *ws)
{
    if (ws->line_count < ws->line_capacity)
    {
        return true;
    }

    size_t new_capacity = ws->line_capacity == 0 ? 16 : ws->line_capacity * 2U;
    if (UNLIKELY(new_capacity < ws->line_capacity || new_capacity > SIZE_MAX / sizeof(*ws->lines)))
    {
        return false;
    }

    line_t **new_lines = memoryReAllocate(ws->lines, new_capacity * sizeof(*new_lines));
    memoryZero(new_lines + ws->line_capacity, (new_capacity - ws->line_capacity) * sizeof(*new_lines));
    ws->lines         = new_lines;
    ws->line_capacity = new_capacity;
    return true;
}

bool usercontrollerRegisterLine(tunnel_t *t, line_t *l, usercontroller_lstate_t *ls)
{
    if (ls->registered)
    {
        return true;
    }

    usercontroller_worker_state_t *ws = usercontrollerGetWorkerState(t, lineGetWID(l));
    if (UNLIKELY(ws == NULL || ! usercontrollerWorkerReserveLine(ws)))
    {
        return false;
    }

    lineRef(l);
    ws->lines[ws->line_count] = l;
    ws->line_count += 1U;
    ls->registered = true;
    return true;
}

static bool usercontrollerWorkerRemoveLine(usercontroller_worker_state_t *ws, line_t *l)
{
    for (size_t i = 0; i < ws->line_count; ++i)
    {
        if (ws->lines[i] == l)
        {
            ws->line_count -= 1U;
            ws->lines[i]              = ws->lines[ws->line_count];
            ws->lines[ws->line_count] = NULL;
            return true;
        }
    }

    return false;
}

void usercontrollerUnregisterLine(tunnel_t *t, line_t *l, usercontroller_lstate_t *ls)
{
    if (! ls->registered)
    {
        return;
    }

    usercontroller_worker_state_t *ws = usercontrollerGetWorkerState(t, lineGetWID(l));
    if (UNLIKELY(ws == NULL || ! usercontrollerWorkerRemoveLine(ws, l)))
    {
        LOGW("UserController: sweep registry lost a tracked line reference");
    }

    ls->registered = false;
    lineUnref(l);
}

// Observe raw arrival independently of forwarding/quota charging. Queueing (or a
// later discard) must not postpone first use or consume multiplier carry.
//
// "Upload" is traffic leaving the user toward the far side; "download" is traffic arriving at the user.
// The user sits on the side the line was initiated from:
//   - started_from_next == false (forward, prev-initiated): upstream payload is the user's upload.
//   - started_from_next == true  (reverse, next-initiated):  upstream payload is the user's download.
// A line started from the next side flips the directional mapping.
//
bool usercontrollerObserveDirectional(tunnel_t *t, usercontroller_lstate_t *ls, uint64_t bytes, bool upstream_payload)
{
    usercontroller_tstate_t *ts = tunnelGetState(t);

    bool     is_upload = (upstream_payload != ls->started_from_next);
    uint64_t up        = is_upload ? bytes : 0;
    uint64_t down      = is_upload ? 0 : bytes;

    return authenticationclientUserObservePayload(
        ts->auth_client_tunnel, &ls->handle, up, down, usercontrollerLocalTimeMS());
}

// Shared admission path. Promotes an unmanaged line to managed using the user currently recorded on
// it, reserving a connection + IP slot and starting sweep-tracking. Used both by upstream Init and by
// the public usercontrollerTunnelTryManageLine() API for nodes that authenticate mid-connection.
//
// Never sends a finish and never destroys line state: on any non-OK result the line is simply left
// unmanaged so the caller can reject it however it wants. Idempotent for already-managed lines, and a
// no-op (kUserAdmissionOk) for lines that carry no user, exactly like Init's passthrough behavior.
user_admission_result_t usercontrollerManageOpenLine(tunnel_t *t, line_t *l)
{
    usercontroller_lstate_t *ls = usercontrollerGetLineState(t, l);
    assert(ls->phase == kUserControllerOpen);

    // Already enforced: do not admit/reserve twice.
    if (ls->managed)
    {
        return kUserAdmissionOk;
    }

    // Only lines that carry a valid authenticated user are subject to limits. Anonymous/no-auth lines
    // (or a caller that promotes before authentication) stay unmanaged passthroughs.
    const user_handle_t *current = lineGetCurrentUser(l);
    if (! userHandleIsValid(current))
    {
        return kUserAdmissionOk;
    }

    usercontroller_tstate_t *ts = tunnelGetState(t);

    ls->handle = *current;
    usercontrollerBuildIpKey(l, &ls->ip_key);

    user_admission_result_t result = authenticationclientUserTryAdmitConnection(
        ts->auth_client_tunnel, &ls->handle, &ls->ip_key, usercontrollerLocalTimeMS());

    if (result != kUserAdmissionOk)
    {
        // Reserved nothing. Every later path gates on `managed`, so the handle/ip_key filled in above
        // are inert until the caller rejects the line or a later call retries.
        return result;
    }

    ls->managed = true;
    if (UNLIKELY(! usercontrollerRegisterLine(t, l, ls)))
    {
        LOGW("UserController: failed to register live enforcement state; rejecting connection");
        authenticationclientUserReleaseConnection(ts->auth_client_tunnel, &ls->handle, &ls->ip_key);
        ls->managed = false;
        return kUserAdmissionInvalid;
    }

    return kUserAdmissionOk;
}

user_admission_result_t usercontrollerTunnelTryManageLine(tunnel_t *t, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    /* Late promotion can start independently of the original Init. */
    if (! tunnelDispatchAdmitCallback(l, t) || usercontrollerGetLineState(t, l)->phase != kUserControllerOpen)
        return kUserAdmissionInvalid;
    return usercontrollerManageOpenLine(t, l);
}

typedef struct
{
    tunnel_t *tunnel;
    line_t   *line;
    uint64_t  id;
} usercontroller_recheck_t;

static void recheckLine(void *userdata)
{
    const usercontroller_recheck_t *check = userdata;
    tunnel_t                       *t     = check->tunnel;
    line_t                         *line  = check->line;
    usercontroller_lstate_t        *ls    = usercontrollerGetLineState(t, line);
    assert(ls->registered && ls->managed);
    const usercontroller_tstate_t *ts = tunnelGetState(t);
    if ((check->id == UINT64_MAX || ls->handle.user_id == check->id) &&
        authenticationclientUserShouldClose(ts->auth_client_tunnel, &ls->handle, usercontrollerLocalTimeMS()))
    {
        usercontrollerLogActiveClose(t, line, ls, "disabled, expired, traffic quota reached, or user removed");
        usercontrollerCloseLine(t, line, kUserControllerCloseInternal);
    }
}

static void usercontrollerRecheck(tunnel_t *t, wid_t wid, uint64_t id)
{
    usercontroller_worker_state_t *ws = usercontrollerGetWorkerState(t, wid);
    if (ws == NULL)
        return;

    size_t i = 0;
    while (i < ws->line_count)
    {
        const size_t             count = ws->line_count;
        line_t *line = ws->lines[i];
        usercontroller_recheck_t check = {.tunnel = t, .line = line, .id = id};
        if (line->is_packet_line)
            recheckLine(&check);
        else
            discard tunnelRunRoot(t, line, recheckLine, &check);
        // Retirement swaps the last entry into the released position.
        if (ws->line_count == count)
            ++i;
    }
}

void usercontrollerSweepTimerCallback(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    if (t != NULL)
        usercontrollerRecheck(t, getLoopWorkerWID(weventGetLoop(timer)), UINT64_MAX);
}

static void usercontrollerRecheckCanceled(void *owner, void *slot, void *unused, worker_message_cancel_reason_e reason)
{
    discard owner;
    discard unused;
    discard reason;
    atomicStoreU64((atomic_ullong *) slot, 0);
}

static void usercontrollerRecheckOnWorker(void *worker_ptr, void *owner, void *slot, void *unused)
{
    discard        unused;
    worker_t      *worker = worker_ptr;
    const uint64_t id     = atomicExchangeU64((atomic_ullong *) slot, 0);
    usercontrollerRecheck(owner, worker->wid, id);
}

/* One outstanding wake per controller and worker. Overlapping different IDs,
 * the maximum ID and full installations conservatively request one sweep.
 * The owner resolves the current line registry and rechecks eligibility. A
 * queued block that has already been reversed cannot close restored users. */
static bool usercontrollerMarkRecheck(atomic_ullong *slot, uint64_t id)
{
    uint64_t pending = atomicLoadU64(slot);
    while (pending != UINT64_MAX && (pending == 0 || pending != id))
    {
        const uint64_t requested = pending == 0 && id != 0 ? id : UINT64_MAX;
        if (atomicCompareExchangeU64(slot, &pending, requested))
            return pending == 0;
    }
    return false;
}

void usercontrollerPostRecheck(tunnel_t *t, uint64_t id)
{
    usercontroller_tstate_t *ts = tunnelGetState(t);
    if (atomicLoadExplicit(&ts->shaping_stopping, memory_order_acquire))
        return;
    for (wid_t wid = 0; wid < ts->worker_count; ++wid)
    {
        atomic_ullong *slot = &ts->worker_states[wid].recheck_id;
        if (! usercontrollerMarkRecheck(slot, id))
            continue;
        if (sendWorkerMessageForceQueueWithCleanup(
                wid, usercontrollerRecheckOnWorker, usercontrollerRecheckCanceled, t, slot, NULL) !=
            kWorkerMessageSubmitAccepted)
        {
            /* Cancellation already cleared this submission. Another policy
             * writer can have claimed the slot again before we return. */
            continue;
        }
    }
}

static void usercontrollerReleaseAccounting(tunnel_t *t, line_t *l, usercontroller_lstate_t *ls)
{
    if (! ls->managed)
    {
        return;
    }

    usercontroller_tstate_t *ts = tunnelGetState(t);
    usercontrollerUnregisterLine(t, l, ls);
    ls->managed = false;
    authenticationclientUserReleaseConnection(ts->auth_client_tunnel, &ls->handle, &ls->ip_key);
}

void usercontrollerLinestateDestroy(tunnel_t *tunnel, line_t *line, line_cleanup_reason_t reason)
{
    discard                  reason;
    usercontroller_lstate_t *state = usercontrollerGetLineState(tunnel, line);
    if (state->phase == kUserControllerClosed)
        return; // Transport refusal before reserving either shaper.
    usercontrollerReleaseAccounting(tunnel, line, state);
    usercontrollerBandwidthDestroy(state);
    lineZeroState(state, sizeof(*state));
}

static void usercontrollerFinishNeighbor(tunnel_t *t, line_t *l, bool next)
{
    if (next)
        tunnelNextUpstreamFinish(t, l);
    else
        tunnelPrevDownstreamFinish(t, l);
}

void usercontrollerCloseLine(tunnel_t *t, line_t *l, usercontroller_close_origin_t origin)
{
    usercontroller_lstate_t *ls = usercontrollerGetLineState(t, l);
    assert(ls->phase == kUserControllerOpen);
    if (origin == kUserControllerCloseInternal)
    {
        if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
        {
            if (ls->managed && ls->payload_mode == kUserControllerPayloadStream)
                tunnelFailLine(t, l);
            else
                tunnelCloseFrom(t, l);
            return;
        }
        const bool owner_next = ls->started_from_next;
        usercontrollerLinestateDestroy(t, l, kLineCleanupNormal);
        usercontrollerFinishNeighbor(t, l, ! owner_next);
        usercontrollerFinishNeighbor(t, l, owner_next);
        return;
    }
    const bool next = origin == kUserControllerCloseFromPrev;
    if (! l->is_packet_line)
    {
        usercontrollerFlushAccepted(t, l, next);
        return;
    }
    usercontrollerLinestateDestroy(t, l, kLineCleanupNormal);
    usercontrollerFinishNeighbor(t, l, next);
}
