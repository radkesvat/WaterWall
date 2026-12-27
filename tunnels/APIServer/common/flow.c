#include "APIServer/structure.h"
#include "loggers/network_logger.h"

enum
{
    kApiOutputChunk = 16 * 1024
};

static void sessionTimer(wtimer_t *timer);

static const char *dispatchError(node_api_dispatch_status_t status)
{
    switch (status)
    {
    case kNodeApiDispatchOk:
        return NULL;
    case kNodeApiDispatchTimeout:
        return "timeout";
    case kNodeApiDispatchShuttingDown:
        return "shutting_down";
    case kNodeApiDispatchResponseTooLarge:
        return "response_too_large";
    default:
        return "busy";
    }
}

static bool startRequest(apiserver_lstate_t *ls)
{
    api_request_t      *r  = ls->requests;
    apiserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    assert(r && ! ls->job && ! ls->output);
    tunnel_t                   *target = NULL;
    const node_api_operation_t *op     = NULL;
    const char                 *error  = r->error;
    if (! error)
    {
        bool authenticated = false;
        error              = apiserverAuthorize(ts, r, &target, &op, &authenticated);
        if (authenticated)
            apiserverMarkAuthenticated(ls);
    }
    if (error)
        return apiserverPublishResponse(ls, error, NULL, kApiResultError, NULL, 0);
    ls->request_token = apiserverNextToken(ts);
    /* Reserve a small usable handler result independently of a smaller encoded
     * envelope cap. Encoding can then classify a valid result as too large. */
    ls->job = nodeApiJobCreate(ts->domain,
                               target,
                               op,
                               lineGetWID(ls->line),
                               ls->session_token,
                               ls->request_token,
                               r->deadline_ms,
                               r->client,
                               nodemanagerConfigName(ls->tunnel->node->node_manager_config),
                               ls->tunnel->node->name,
                               r->body,
                               r->body_size,
                               max(ts->limits.max_response_envelope, (size_t) kApiMinimumResultAllowance),
                               ts->limits.handler_working_memory);
    if (! ls->job)
        return apiserverPublishResponse(
            ls, nodeApiAdmissionIsOpen() ? "busy" : "shutting_down", NULL, kApiResultError, NULL, 0);
    /* Owner pending state is already visible if refusal cleanup runs inline. */
    node_api_dispatch_status_t result = nodeApiJobSubmit(ls->job);
    if (result != kNodeApiDispatchOk)
    {
        apiserverAbandonJob(ls);
        return apiserverPublishResponse(ls, dispatchError(result), NULL, kApiResultError, NULL, 0);
    }
    return true;
}

static uint64_t minimum(uint64_t current, uint64_t value)
{
    return value && value < current ? value : current;
}

bool apiserverArmTimer(apiserver_lstate_t *ls)
{
    assert(! ls->quiesced);
    uint64_t now = nodeApiNowMs();
    uint64_t due = UINT64_MAX;
    due          = minimum(due, ls->frame_deadline);
    due          = minimum(due, ls->output_deadline);
    for (api_request_t *r = ls->requests; r; r = r->next)
        due = minimum(due, r->deadline_ms);
    if (! ls->requests && ! ls->input_head && ! ls->frame_deadline && ! ls->output)
        due = minimum(due, ls->idle_deadline);
    if (due == UINT64_MAX)
    {
        /* A bounded turn can leave only raw input for its continuation. */
        wtimerDeleteAndClear(&ls->timer);
        return true;
    }
    uint64_t wait = due > now ? due - now : 1;
    if (wait > UINT32_MAX)
        wait = UINT32_MAX;
    wloop_t *loop = getWorkerLoop(lineGetWID(ls->line));
    if (ls->timer)
    {
        /* Reset uses the owner's cached time, including outside loop dispatch.
         * It also suppresses an obsolete due-pending delivery. */
        wloopUpdateTime(loop);
        return wtimerReset(ls->timer, (uint32_t) wait);
    }
    ls->timer = wtimerAdd(loop, sessionTimer, (uint32_t) wait, 1);
    if (! ls->timer)
        return false;
    weventSetUserData(ls->timer, ls);
    return true;
}

/* Session cleanup cancels the timer and continuation on the owner.
 * The return hop can still retire before its Finish reaches the gateway. */
static void continueSession(void *userdata)
{
    apiserver_lstate_t *ls = userdata;
    if (lineCanStartWork(ls->line, ls->tunnel))
        apiserverProgress(ls->tunnel, ls->line);
}

static bool waitingToWrite(apiserver_lstate_t *ls)
{
    return tunnelNeighborPayloadBlocked(ls->tunnel, ls->line, false) ||
           tunnelPressurePending(ls->tunnel, ls->line, false);
}

static bool scheduleRunnableWork(apiserver_lstate_t *ls)
{
    const apiserver_tstate_t *ts         = tunnelGetState(ls->tunnel);
    const bool                parse_more = ls->input_head && ls->request_count < ts->limits.max_queued_requests + 1 &&
                            ! (ls->requests_tail && ls->requests_tail->close);
    const bool request_ready = ls->requests && ! ls->job && ! ls->output;
    if (! parse_more && ! request_ready && ! (ls->output && ! ls->output_paused))
        return true;
    if (! parse_more && ! tunnelDispatchHasRunnableEntries(ls->line))
    {
        // The gateway still owns the encoded bytes behind an empty gate.
        // A later operation must also wait for a previous response handed
        // to WW. It may have a side effect even if no reply can reach us.
        if (ls->output && waitingToWrite(ls))
            return tunnelDecide(
                ls->tunnel, ls->line, false, kTunnelDecisionWritable, false, &ls->delivery, continueSession, ls);
        if (request_ready && tunnelPayloadPending(ls->line, false))
            return tunnelDecide(
                ls->tunnel, ls->line, false, kTunnelDecisionDelivery, false, &ls->delivery, continueSession, ls);
    }
    return wloopDefer(getWorkerLoop(lineGetWID(ls->line)), &ls->continuation, continueSession, ls);
}

static bool checkDeadlines(apiserver_lstate_t *ls)
{
    uint64_t now = nodeApiNowMs();
    for (api_request_t *r = ls->requests ? ls->requests->next : NULL; r; r = r->next)
        if (r->deadline_ms && now >= r->deadline_ms)
        {
            LOGW("APIServer: closing session: queued request deadline expired "
                 "(overdue_ms=%" PRIu64 ", request_timeout_ms=%u)",
                 now - r->deadline_ms,
                 ((apiserver_tstate_t *) tunnelGetState(ls->tunnel))->limits.request_timeout_ms);
            return false; /* Never insert a later timeout ahead of the head reply. */
        }
    if (ls->output_deadline && now >= ls->output_deadline)
    {
        LOGW("APIServer: closing session: output deadline expired "
             "(sent_bytes=%zu, output_bytes=%zu, overdue_ms=%" PRIu64 ", output_timeout_ms=%u)",
             ls->output_offset,
             ls->output_size,
             now - ls->output_deadline,
             ((apiserver_tstate_t *) tunnelGetState(ls->tunnel))->limits.output_timeout_ms);
        return false;
    }
    if (ls->frame_deadline && now >= ls->frame_deadline)
    {
        if (! apiserverFramingError(ls, "timeout"))
            return false;
    }
    if (ls->requests && ls->requests->deadline_ms && now >= ls->requests->deadline_ms)
    {
        LOGW("APIServer: request deadline expired; sending timeout and closing session "
             "(overdue_ms=%" PRIu64 ", request_timeout_ms=%u)",
             now - ls->requests->deadline_ms,
             ((apiserver_tstate_t *) tunnelGetState(ls->tunnel))->limits.request_timeout_ms);
        apiserverAbandonJob(ls);
        ls->requests->close = true;
        if (! apiserverPublishResponse(ls, "timeout", NULL, kApiResultError, NULL, 0))
            return false;
    }
    if (! ls->requests && ! ls->input_head && ! ls->frame_deadline && ! ls->output && now >= ls->idle_deadline)
    {
        LOGD("APIServer: closing idle session (idle_timeout_ms=%u)",
             ((apiserver_tstate_t *) tunnelGetState(ls->tunnel))->limits.idle_timeout_ms);
        return false;
    }
    return true;
}

static void releaseInput(void *userdata)
{
    apiserver_lstate_t *ls = userdata;
    ls->input_paused       = false;
    tunnelPrevDownstreamResume(ls->tunnel, ls->line);
}

static bool pressure(apiserver_lstate_t *ls)
{
    apiserver_tstate_t *ts     = tunnelGetState(ls->tunnel);
    bool                paused = ls->input_paused && ! tunnelFeedbackPending(&ls->release);
    /* Copied incomplete bytes remain hard input, but need further producer input
     * to complete. Only queued work and raw backlog exert byte pressure. */
    assert(ls->input_bytes >= ls->header_size + ls->frame_used);
    size_t pressure_bytes = ls->input_bytes - (ls->header_size + ls->frame_used);
    /* Completed requests keep their wire charge until their output drains.
     * Reserve no memory here: predict whether those older bytes leave room for
     * this frame (or any permitted next frame before its header is known).
     * Raw/partial bytes already counted in input_bytes are part of that frame,
     * not an additional missing-input charge. The FIFO is count-bounded. */
    const size_t completed_bytes = ls->request_wire_bytes;
    assert(completed_bytes <= ls->input_bytes);
    const size_t next_frame =
        (ls->header_size == sizeof(ls->header) ? ls->frame_size : ts->limits.max_request_envelope) + sizeof(ls->header);
    assert(next_frame <= ts->limits.max_input_bytes);
    const bool needs_room = completed_bytes > ts->limits.max_input_bytes - next_frame;
    if (ls->request_count >= ts->limits.max_queued_requests + 1 || needs_room ||
        pressure_bytes >= ts->limits.max_input_bytes - ts->limits.max_input_bytes / 4 ||
        ls->input_fragments >= ts->limits.max_input_fragments - ts->limits.max_input_fragments / 4)
        paused = true;
    else if (ls->request_count <= ts->limits.max_queued_requests / 2 &&
             pressure_bytes <= ts->limits.max_input_bytes / 2 &&
             ls->input_fragments <= ts->limits.max_input_fragments / 2)
        paused = false;
    tunnel_t *t      = ls->tunnel;
    line_t   *line   = ls->line;
    // Predictive pressure alone must still let a fragmented length
    // arrive. A smaller declared frame can release the hold immediately.
    const bool need_header = needs_room && ls->header_size < sizeof(ls->header) &&
                             ls->request_count < ts->limits.max_queued_requests + 1 && ! ls->input_head &&
                             completed_bytes <= ts->limits.max_input_bytes - sizeof(ls->header);
    const bool block = paused && ! need_header;
    if (block != ls->input_blocked)
    {
        ls->input_blocked = block;
        (block ? tunnelBlockUpstreamPayload : tunnelUnblockUpstreamPayload)(t, line);
    }
    if (paused)
    {
        tunnelCancelFeedback(&ls->release);
        if (! ls->input_paused)
        {
            ls->input_paused = true;
            tunnelPrevDownstreamPause(t, line);
        }
    }
    else if (ls->input_paused && ! tunnelFeedbackPending(&ls->release))
    {
        if (tunnelReceiverPayloadPending(t, line, true))
            return tunnelDecide(t, line, true, kTunnelDecisionInputDrained, false, &ls->release, releaseInput, ls);
        releaseInput(ls);
    }
    return tunnelCanSend(t, line, false);
}

/* A disconnect can seal the return edge while a completed job still
 * holds the request queue full. Drain the in-flight requests so ordered
 * Finish can retire the session without waiting for a request timeout. */
static bool clientAttached(apiserver_lstate_t *ls)
{
    if (tunnelCanSend(ls->tunnel, ls->line, false))
        return true;
    if (ls->input_blocked)
    {
        ls->input_blocked = false;
        tunnelUnblockUpstreamPayload(ls->tunnel, ls->line);
    }
    return false;
}

void apiserverProgress(tunnel_t *t, line_t *line)
{
    apiserver_lstate_t *ls = lineGetState(line, t);
    if (ls->quiesced || ! clientAttached(ls))
        return;
    /* This call services the pending turn. Any remaining work must yield to
     * a new snapshot, even if the old continuation was already captured. */
    tunnelCancelFeedback(&ls->delivery);
    if (wloopDeferPending(&ls->continuation))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(line)), &ls->continuation);
    bool     good         = checkDeadlines(ls) && apiserverParseInput(ls);
    size_t   output_bytes = 0;
    unsigned responses    = 0;
    while (good && responses < kApiTurnFrames)
    {
        if (! ls->job && ! ls->output && ls->requests)
        {
            if (tunnelDeliveryPending(line, false))
                break;
            good = startRequest(ls);
        }
        if (! good || ! ls->output || ls->output_paused || output_bytes >= kApiTurnBytes || waitingToWrite(ls))
            break;
        size_t n = ls->output_size - ls->output_offset;
        n        = min(n, min((size_t) kApiOutputChunk, kApiTurnBytes - output_bytes));
        buffer_pool_fit_t fit;
        buffer_pool_t    *pool    = lineGetBufferPool(line);
        uint16_t          padding = bufferpoolGetLargeBufferPadding(pool);
        if (! bufferpoolQueryBestFit(pool, n, padding, &fit) || ! apiserverReserve(ls, fit.allocation_charge))
        {
            good = false;
            break;
        }
        sbuf_t *out = bufferpoolGetBestFit(pool, n, padding);
        memcpy(sbufGetMutablePtr(out), ls->output + ls->output_offset, n);
        sbufSetLength(out, n);
        ls->output_offset += n;
        output_bytes += n;
        /* Transfer ownership and retire this chunk's local reservation before reentry. */
        apiserverRelease(ls, fit.allocation_charge);
        tunnelPrevDownstreamPayload(t, line, out);
        if (! clientAttached(ls))
            return;
        if (ls->output_offset == ls->output_size)
        {
            bool close = ls->close_after_output;
            apiserverRelease(ls, ls->output_size);
            memorySecureZero(ls->output, ls->output_size);
            memoryFree(ls->output);
            ls->output      = NULL;
            ls->output_size = ls->output_offset = 0;
            ls->output_deadline                 = 0;
            ls->close_after_output              = false;
            apiserverReleaseRequest(ls);
            ls->idle_deadline = nodeApiNowMs() + ((apiserver_tstate_t *) tunnelGetState(t))->limits.idle_timeout_ms;
            ++responses;
            if (close)
            {
                tunnelCloseFrom(t, line);
                return;
            }
        }
    }
    if (good)
    {
        good = pressure(ls) && apiserverArmTimer(ls) && scheduleRunnableWork(ls);
    }
    if (! good)
    {
        if (ls->output || ls->frame_deadline)
            tunnelFailLine(t, line);
        else
            tunnelCloseFrom(t, line);
    }
}

static void sessionTimer(wtimer_t *timer)
{
    apiserver_lstate_t *ls = weventGetUserdata(timer);
    assert(ls && ls->timer == timer);
    ls->timer = NULL; /* Due one-shot belongs to pending-event reclamation. */
    continueSession(ls);
}

void apiserverComplete(void *context, uint64_t session, uint64_t request, const node_api_reply_t *reply)
{
    tunnel_t           *t   = context;
    apiserver_tstate_t *ts  = tunnelGetState(t);
    wid_t               wid = getCurrentWorkerWID();
    apiserver_lstate_t *ls  = ts->sessions[wid];
    for (; ls; ls = ls->next)
        if (ls->session_token == session)
            break;
    if (! ls || ls->request_token != request || ! ls->job || ls->quiesced || ! lineCanStartWork(ls->line, t) ||
        ! clientAttached(ls))
        return;
    node_api_job_t *job = ls->job;
    ls->job             = NULL;
    nodeApiJobRelease(job); /* Completion still owns its independent job reference. */
    line_t *line = ls->line;
    if (! apiserverPublishResponse(
            ls, dispatchError(reply->status), reply->operation, reply->result_code, reply->body, reply->body_size))
    {
        tunnelFailLine(t, line);
        return;
    }
    /* Encoding the reply above cannot call out or replace the session. */
    apiserverProgress(t, line);
}
