#include "structure.h"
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
    tunnelCloseFrom(ls->owner, ls->line, connectionfisherclientLinestateDestroyChild);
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
    if (! lineCanStartWork(child, t) ||
        (main_line != NULL ? ! lineCanStartWork(main_line, t) : ! closeDrainIsActive(&ls->close_drain)))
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
        if (tunnelDeliveryPending(child, true) || (main_line != NULL && tunnelDispatchHasRunnableEntries(main_line)))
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
        sbuf_t *buf = tunnelPopStreamPiece(child, true, &queue_owner->pending_up);
        bytes_submitted += sbufGetLength(buf);
        tunnelNextUpstreamPayload(t, child, buf);
    }
}

void connectionfisherclientScheduleUploadDrain(connectionfisherclient_lstate_t *ls)
{
    if (ls->pause_from_next || wloopDeferPending(&ls->wake) || tunnelFeedbackPending(&ls->feedback))
        return;
    if (ls->main_line == NULL)
    {
        if (! closeDrainIsActive(&ls->close_drain))
            return;
    }
    else
    {
        connectionfisherclient_lstate_t *main_ls = lineGetState(ls->main_line, ls->owner);
        if (! main_ls->pause_sent_to_prev)
            return;
    }
    /* Child cleanup cancels the wake. The upload drain checks its slot before work.
     * Quiescence can refuse a wake. Stop owns every group and detached drain. */
    discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, drainPendingUploads, ls);
}

static void closeCandidate(tunnel_t *t, line_t *child)
{
    if (lineCanStartWork(child, t))
        tunnelCloseFrom(t, child, connectionfisherclientLinestateDestroyChild);
    lineUnref(child);
}

/* Both the ownership array and all child backlinks are detached before a
 * single notification. Timeout and Stop can run outside dispatch, where
 * closing the main or one candidate can settle another immediately. */
static void retireGroup(tunnel_t *t, line_t *main_line, bool main_finish_received, line_t *failed_child)
{
    connectionfisherclient_lstate_t *ls = lineGetState(main_line, t);
    assert(ls->role == kConnectionFisherClientRoleMain);
    if (ls->link == NULL)
    {
        /* A received Finish won against an earlier cross-line close. */
        assert(main_finish_received);
        connectionfisherclientLinestateDestroyMain(t, main_line);
        return;
    }
    connectionfisherclientUnregisterMain(ls);
    line_t **children    = ls->child_lines;
    uint32_t child_count = ls->child_count;
    line_t  *winner      = main_finish_received && ! main_line->aborting ? ls->selected_child : NULL;
    ls->child_lines      = NULL;
    ls->child_count      = 0;
    ls->open_child_count = 0;
    ls->selected_child   = NULL;

    for (uint32_t i = 0; i < child_count; ++i)
    {
        line_t *child = children[i];
        if (child == NULL)
            continue;
        lineRef(child);
        connectionfisherclient_lstate_t *child_ls = lineGetState(child, t);
        assert(child_ls->main_line == main_line);
        tunnelCancelFeedback(&child_ls->feedback);
        child_ls->main_line = NULL;
        lineUnref(main_line);
        if (child == failed_child || child == winner)
            children[i] = NULL;
    }

    if (winner != NULL)
    {
        connectionfisherclient_lstate_t *child_ls = lineGetState(winner, t);
        assert(child_ls->child_handshake_complete);
        if (! lineCanStartWork(winner, t) ||
            (bufferqueueGetEntryCount(&ls->pending_up) == 0 && ! tunnelPayloadPending(winner, true)))
            closeCandidate(t, winner);
        else
        {
            child_ls->pending_up = ls->pending_up;
            bufferqueueInitEmpty(&ls->pending_up);
            connectionfisherclient_tstate_t *ts = tunnelGetState(t);
            closeDrainBegin(&child_ls->close_drain, &ts->workers[lineGetWID(winner)].drains, closeDrainExpired);
            if (! closeDrainArm(&child_ls->close_drain, getCurrentWorkerLoop()))
                finishDrain(child_ls, "close drain timer refused");
            else
            {
                if (ls->pause_from_prev)
                    tunnelNextUpstreamResume(t, winner);
                connectionfisherclientScheduleUploadDrain(child_ls);
            }
            lineUnref(winner);
        }
    }

    if (main_finish_received)
        connectionfisherclientLinestateDestroyMain(t, main_line);
    else
        tunnelCloseFrom(t, main_line, connectionfisherclientLinestateDestroyMain);

    if (failed_child != NULL)
        closeCandidate(t, failed_child);
    for (uint32_t i = 0; i < child_count; ++i)
        if (children[i] != NULL)
            closeCandidate(t, children[i]);
    memoryFree(children);
}

void connectionfisherclientCloseMainLine(tunnel_t *t, line_t *main_line)
{
    retireGroup(t, main_line, false, NULL);
}

void connectionfisherclientCloseMainLineFromUpstream(tunnel_t *t, line_t *main_line)
{
    retireGroup(t, main_line, true, NULL);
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
        connectionfisherclientCloseMainLine(t, worker->mains->line);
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
    main_ls->selected_child   = child;
    main_ls->open_child_count = 1;
    wtimerDeleteAndClear(&main_ls->selection_timer);

    for (uint32_t i = 0; i < main_ls->child_count; ++i)
    {
        line_t *candidate = main_ls->child_lines[i];
        if (candidate == NULL || candidate == child)
            continue;
        connectionfisherclient_lstate_t *loser = lineGetState(candidate, t);
        assert(loser->main_line == main_line);
        loser->main_line        = NULL;
        main_ls->child_lines[i] = NULL;
        lineUnref(main_line);
        tunnelCloseFrom(t, candidate, connectionfisherclientLinestateDestroyChild);
    }

    if (ls->pause_from_next)
        connectionfisherclientPauseMain(t, main_line);
    if (main_ls->pause_from_prev)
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
        retireGroup(t, child_ls->main_line, false, child_l);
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
        retireGroup(t, child_ls->main_line, false, child_l);
        return;
    }

    child_ls->child_handshake_complete = true;

    selectChild(t, child_l);
}
