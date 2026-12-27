#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

#include "loggers/network_logger.h"

static const uint8_t kConnectionFisherClientPing[kConnectionFisherHandshakeLength]  = {'F', 'I', 'S', 'H', '?'};
static const uint8_t kConnectionFisherClientReply[kConnectionFisherHandshakeLength] = {'F', 'I', 'S', 'H', '!'};

void connectionfisherclientSendPing(tunnel_t *t, line_t *child)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(child));
    sbufSetLength(buf, kConnectionFisherHandshakeLength);
    memoryCopy(sbufGetMutablePtr(buf), kConnectionFisherClientPing, kConnectionFisherHandshakeLength);
    tunnelNextUpstreamPayload(t, child, buf);
}

void connectionfisherclientPauseMain(tunnel_t *t, line_t *main_line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(main_line, t);
    tunnelBlockUpstreamPayload(t, main_line);
    if (! ls->pause_sent_to_prev)
    {
        ls->pause_sent_to_prev = true;
        tunnelPrevDownstreamPause(t, main_line);
    }
}

static void finishDrain(connectionfisherclient_lstate_t *ls, const char *reason)
{
    if (reason != NULL)
        LOGW("ConnectionFisherClient: %s with %zu undelivered upstream bytes",
             reason,
             bufferqueueGetLength(&ls->pending_up));
    closeDrainEnd(&ls->close_drain);
    if (reason != NULL)
        tunnelFailLine(ls->owner, ls->line);
    else
        tunnelCloseFrom(ls->owner, ls->line);
}

static void closeDrainExpired(close_drain_t *drain)
{
    connectionfisherclient_lstate_t *ls = container_of(drain, connectionfisherclient_lstate_t, close_drain);
    finishDrain(ls, "close drain timed out");
}

/* The winner owns this wake. Upload feedback and any call on the
 * other line wait for its return. Recheck both lines on each restart
 * and wait for the last write's Pause before releasing the source. */
static void drainPendingUploads(void *userdata)
{
    connectionfisherclient_lstate_t *ls        = userdata;
    tunnel_t                        *t         = ls->owner;
    line_t                          *child     = ls->line;
    line_t                          *main_line = ls->main_line;
    if (! tunnelDispatchAdmitCallback(child, t) ||
        (main_line != NULL ? ! tunnelDispatchAdmitCallback(main_line, t) : ! closeDrainIsActive(&ls->close_drain)))
        return;

    connectionfisherclient_lstate_t *queue_owner     = main_line == NULL ? ls : lineGetState(main_line, t);
    size_t                           bytes_submitted = 0;
    unsigned                         pieces_left     = 64;
    for (;;)
    {
        if (main_line == NULL && closeDrainTimeRemaining(&ls->close_drain) == 0)
        {
            finishDrain(ls, "close drain deadline ended");
            return;
        }
        if (main_line ? tunnelLinkedDeliveryPending(main_line, child, true) : tunnelDeliveryPending(child, true))
        {
            // An echo or Pause can queue more work on the main line.
            // Revalidate both at delivery. Stop owns a refused wake.
            const bool waiting =
                main_line ? tunnelAfterLinkedPayload(main_line, child, true, &ls->feedback, drainPendingUploads, ls)
                          : tunnelAfterPayload(child, true, &ls->feedback, drainPendingUploads, ls);
            discard    waiting;
            return;
        }
        if (bufferqueueGetEntryCount(&queue_owner->pending_up) == 0)
        {
            if (main_line == NULL)
                finishDrain(ls, NULL);
            else if (! ls->pause_from_next && queue_owner->pause_sent_to_prev)
            {
                bufferqueueDestroy(&queue_owner->pending_up);
                tunnelUnblockUpstreamPayload(t, main_line);
                // The next input, even an empty one, schedules this pump again.
                if (tunnelReceiverPayloadPending(t, main_line, true))
                    return;
                queue_owner->pause_sent_to_prev = false;
                tunnelPrevDownstreamResume(t, main_line);
            }
            return;
        }
        if (ls->pause_from_next)
            return;
        if (pieces_left-- == 0 || bytes_submitted >= kTunnelPayloadHandoffBytes)
        {
            connectionfisherclientScheduleUploadDrain(ls);
            return;
        }
        sbuf_t *buf = tunnelPopStreamPiece(child, &queue_owner->pending_up);
        bytes_submitted += sbufGetLength(buf);
        if (tunnelSubmitPayload(t, child, true, buf, NULL, NULL) == kTunnelPayloadRefused)
        {
            tunnelFailLine(t, child);
            return;
        }
    }
}

void connectionfisherclientScheduleUploadDrain(connectionfisherclient_lstate_t *ls)
{
    if (wloopDeferPending(&ls->wake) || tunnelFeedbackPending(&ls->feedback))
        return;
    if (ls->main_line == NULL)
    {
        /* Pause prevents a new write. The last handoff may already
         * belong to WW and settle without a transport Resume. */
        if (! closeDrainIsActive(&ls->close_drain) ||
            (ls->pause_from_next && bufferqueueGetEntryCount(&ls->pending_up) != 0))
            return;
    }
    else
    {
        connectionfisherclient_lstate_t *main_ls = lineGetState(ls->main_line, ls->owner);
        if (ls->pause_from_next || ! main_ls->pause_sent_to_prev)
            return;
    }
    /* Child cleanup cancels the wake. The upload drain checks its slot before work.
     * Quiescence can refuse a wake. Stop owns every group and detached drain. */
    discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, drainPendingUploads, ls);
}

/* Either Finish itself or a protected decision on the deferred main
 * transfers the winner. The five-second clock stopped at validation.
 * The detached drain inherits the time at which WW accepted Finish. */
bool connectionfisherclientTransferWinner(tunnel_t *t, line_t *main)
{
    connectionfisherclient_lstate_t *ls     = lineGetState(main, t);
    line_t                          *winner = ls->selected_child;
    if (winner == NULL)
        return false;
    connectionfisherclient_lstate_t *child = lineGetState(winner, t);
    assert(child->main_line == main && child->child_handshake_complete && ls->open_child_count == 1);

    if (bufferqueueGetEntryCount(&ls->pending_up) == 0)
    {
        if (! tunnelPayloadPending(winner, true))
            return true; // Main cleanup closes the winner with the rest of the group.
        /* Read EOF can seal the transport while WW still owes an earlier
         * upload. Only bytes in our private FIFO need a new submission. */
        if (! tunnelDispatchAdmitCallback(winner, t))
            return false;
    }
    else if (! tunnelCanSend(t, winner, true))
        return false;

    tunnelCancelFeedback(&child->feedback);
    const uint64_t                   deadline = tunnelFinishTimeMS(t, main) + kCloseDrainTimeoutMs;
    connectionfisherclient_tstate_t *ts       = tunnelGetState(t);
    closeDrainBeginAt(&child->close_drain, &ts->workers[lineGetWID(main)].drains, closeDrainExpired, deadline);
    if (! closeDrainArm(&child->close_drain, getCurrentWorkerLoop()))
    {
        closeDrainEnd(&child->close_drain);
        return false;
    }

    child->pending_up = ls->pending_up;
    bufferqueueInitEmpty(&ls->pending_up);
    ls->child_lines[child->child_slot] = NULL;
    ls->selected_child                 = NULL;
    ls->open_child_count               = 0;
    child->main_line                   = NULL;
    lineUnref(main);
    if (ls->pause_from_prev)
        tunnelNextUpstreamResume(t, winner);
    connectionfisherclientScheduleUploadDrain(child);
    return true;
}

static void transferAfterSelection(void *userdata)
{
    connectionfisherclient_lstate_t *ls = userdata;
    if (! connectionfisherclientTransferWinner(ls->owner, ls->line))
        tunnelFailLine(ls->owner, ls->line);
    else
        tunnelCompleteFinish(ls->owner, ls->line);
}

void connectionfisherclientQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    connectionfisherclient_tstate_t *ts     = tunnelGetState(t);
    connectionfisherclient_worker_t *worker = &ts->workers[wid];
    wloop_t                         *loop   = getWorkerLoop(wid);
    for (connectionfisherclient_lstate_t *ls = worker->mains; ls != NULL; ls = ls->next_main)
    {
        wtimerDeleteAndClear(&ls->selection_timer);
        tunnelCancelFeedback(&ls->feedback);
        tunnelCancelDrain(&ls->selection_timeout);
        if (ls->selected_child != NULL)
        {
            connectionfisherclient_lstate_t *child = lineGetState(ls->selected_child, t);
            discard                          wloopDeferCancel(loop, &child->wake);
            tunnelCancelFeedback(&child->feedback);
        }
    }
    for (close_drain_t *drain = worker->drains; drain != NULL; drain = drain->next)
    {
        connectionfisherclient_lstate_t *child = container_of(drain, connectionfisherclient_lstate_t, close_drain);
        discard                          wloopDeferCancel(loop, &child->wake);
        tunnelCancelFeedback(&child->feedback);
        closeDrainCancelTimer(drain);
    }
}

void connectionfisherclientStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    connectionfisherclient_tstate_t *ts     = tunnelGetState(t);
    connectionfisherclient_worker_t *worker = &ts->workers[wid];
    while (worker->mains != NULL)
        tunnelFailLine(t, worker->mains->line);
    while (worker->drains != NULL)
        finishDrain(container_of(worker->drains, connectionfisherclient_lstate_t, close_drain),
                    "worker stopped during close drain");
}

/* This runs in the winning child's downstream frame. Every other line
 * queues, so detach all losing associations before any callback can run. */
static void selectChild(tunnel_t *t, line_t *child)
{
    connectionfisherclient_lstate_t *ls        = lineGetState(child, t);
    line_t                          *main_line = ls->main_line;
    connectionfisherclient_lstate_t *main_ls   = lineGetState(main_line, t);
    assert(main_ls->selected_child == NULL && main_ls->child_lines[ls->child_slot] == child);
    // The main can still be active or waiting in deferred Finish for this reply.
    if (! tunnelDispatchHasTime(main_line))
        return;
    if (getHRTimeUs() / 1000U >= main_ls->selection_deadline_ms)
    {
        tunnelFailLine(t, main_line);
        return;
    }
    if (! tunnelCanSend(t, child, true))
    {
        tunnelFailLine(t, child);
        return;
    }
    ls->child_handshake_complete = true;
    main_ls->selected_child   = child;
    main_ls->open_child_count = 1;
    wtimerDeleteAndClear(&main_ls->selection_timer);
    tunnelCancelDrain(&main_ls->selection_timeout);

    for (uint32_t i = 0; i < main_ls->child_count; ++i)
    {
        line_t *candidate = main_ls->child_lines[i];
        if (candidate == NULL || candidate == child)
            continue;
        connectionfisherclient_lstate_t *loser = lineGetState(candidate, t);
        assert(loser->main_line == main_line);
        loser->main_line = NULL;
        lineUnref(main_line);
    }
    for (uint32_t i = 0; i < main_ls->child_count; ++i)
    {
        line_t *candidate = main_ls->child_lines[i];
        if (candidate == NULL || candidate == child)
            continue;
        main_ls->child_lines[i] = NULL;
        tunnelCloseFrom(t, candidate);
    }

    if (tunnelFinishIsDeferred(t, main_line))
    {
        bufferstreamDestroy(&ls->read_stream);
        ls->read_stream = (buffer_stream_t) {0};
        if (! tunnelDecide(
                t, main_line, true, kTunnelDecisionReady, true, &main_ls->feedback, transferAfterSelection, main_ls))
            tunnelFailLine(t, main_line);
        return;
    }
    if (ls->pause_from_next)
        connectionfisherclientPauseMain(t, main_line);
    if (main_ls->pause_from_prev && tunnelCanSend(t, main_line, false))
        tunnelNextUpstreamPause(t, child);

    /* A coalesced body is the first reply. Its submission precedes any
     * request induced by the owner or the independent backlog producer. */
    if (! bufferstreamIsEmpty(&ls->read_stream))
        tunnelPrevDownstreamPayload(t, main_line, bufferstreamFullRead(&ls->read_stream));
    bufferstreamDestroy(&ls->read_stream);
    ls->read_stream = (buffer_stream_t) {0};
    connectionfisherclientScheduleUploadDrain(ls);
}

void connectionfisherclientHandleChildHandshakePayload(tunnel_t *t, line_t *child_l, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *child_ls = lineGetState(child_l, t);

    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(child_l, buf);
        return;
    }
    const size_t limit = kConnectionFisherHandshakeLength + kConnectionFisherMaxPendingUpBytes;
    if (sbufGetLength(buf) > limit - bufferstreamGetLength(&child_ls->read_stream))
    {
        LOGW("ConnectionFisherClient: closing child connection: reply and coalesced application data exceeded "
             "the pending limit (retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu)",
             bufferstreamGetLength(&child_ls->read_stream),
             sbufGetLength(buf),
             limit);
        lineReuseBuffer(child_l, buf);
        tunnelFailLine(t, child_l);
        return;
    }

    buf = sbufEnsureOrdinary(lineGetBufferPool(child_l), buf);
    bufferstreamPush(&child_ls->read_stream, buf);

    if (bufferstreamGetLength(&child_ls->read_stream) < kConnectionFisherHandshakeLength)
    {
        return;
    }

    sbuf_t *reply = bufferstreamReadExact(&child_ls->read_stream, kConnectionFisherHandshakeLength);
    bool    valid =
        memoryCompare(sbufGetRawPtr(reply), kConnectionFisherClientReply, kConnectionFisherHandshakeLength) == 0;

    lineReuseBuffer(child_l, reply);

    if (! valid)
    {
        LOGW("ConnectionFisherClient: child line received bytes that do not match the ConnectionFisher reply");
        tunnelFailLine(t, child_l);
        return;
    }

    selectChild(t, child_l);
}
