#include "../../Internals/paired_streams.h"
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

/* The race must accept FISH! from every candidate. Only the selected
 * transport inherits application pressure. */
static void applicationChanged(connectionfisherclient_lstate_t *ls)
{
    assert(ls->selected_child);
    const bool paused = pairedConsumerPaused(ls->owner, ls->line, false);
    pairedSourcePressure(ls->owner, ls->selected_child, false, paused);
}

static void transportChanged(connectionfisherclient_lstate_t *ls)
{
    if (pairedConsumerPaused(ls->owner, ls->line, true) && tunnelDispatchAdmitCallback(ls->main_line, ls->owner))
        tunnelHoldUpstreamInput(ls->owner, ls->main_line);
}

static void finishDrain(connectionfisherclient_lstate_t *ls, const char *reason)
{
    if (reason != NULL)
        LOGW("ConnectionFisherClient: %s with %zu undelivered upstream bytes",
             reason,
             ls->detached_upload ? sbufGetLength(ls->detached_upload) : (size_t) 0);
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
 * and check pressure from the last write before releasing the source. */
static void drainPendingUploads(void *userdata)
{
    connectionfisherclient_lstate_t *ls        = userdata;
    tunnel_t                        *t         = ls->owner;
    line_t                          *child     = ls->line;
    line_t                          *main_line = ls->main_line;
    if (! tunnelDispatchAdmitCallback(child, t) ||
        (main_line != NULL ? ! tunnelDispatchAdmitCallback(main_line, t) : ! closeDrainIsActive(&ls->close_drain)))
        return;

    if (main_line && tunnelDispatchHasRunnableEntries(main_line))
    {
        if (! tunnelNotifyIdle(t, main_line, true, false))
            tunnelFailLine(t, main_line);
        return;
    }
    if (! main_line && ! closeDrainTimeRemaining(&ls->close_drain))
    {
        finishDrain(ls, "close drain deadline ended");
        return;
    }
    if (tunnelDeliveryPending(child, true))
    {
        if (! tunnelNotifyDelivery(t, child, true, false))
            tunnelFailLine(t, child);
        return;
    }

    if (main_line)
    {
        if (tunnelInputHasItem(t, main_line, true) && pairedWaitWritable(t, child, true))
            return;
        if (! pairedConsumerPaused(t, child, true))
        {
            // Release the independently mapped transport hold. WW keeps
            // the callback hold through the last handoff and ordered replay.
            tunnelReleaseUpstreamInput(t, main_line);
            tunnelResumeInput(t, main_line, true);
        }
        return;
    }

    if (! ls->detached_upload)
    {
        finishDrain(ls, NULL);
        return;
    }
    if (pairedWaitWritable(t, child, true))
        return;
    sbuf_t *buf = tunnelTakeStreamPiece(child, &ls->detached_upload);
    if (tunnelSubmitPayload(t, child, true, buf, NULL, NULL) == kTunnelPayloadRefused)
    {
        tunnelFailLine(t, child);
        return;
    }
    if (ls->detached_upload)
        connectionfisherclientScheduleUploadDrain(ls);
    else if (tunnelDeliveryPending(child, true))
    {
        if (! tunnelNotifyDelivery(t, child, true, false))
            tunnelFailLine(t, child);
    }
    else
        finishDrain(ls, NULL);
}

void connectionfisherclientScheduleUploadDrain(connectionfisherclient_lstate_t *ls)
{
    if (wloopDeferPending(&ls->wake) ||
        tunnelNotifyPending(ls->owner, ls->line, true, kNotifyDelivery | kNotifyWritable) ||
        (ls->main_line && tunnelNotifyPending(ls->owner, ls->main_line, true, kNotifyIdle)))
        return;
    if (ls->main_line == NULL
            ? ! closeDrainIsActive(&ls->close_drain)
            : ! tunnelInputHeld(ls->owner, ls->main_line, true) && ! tunnelInputHasItem(ls->owner, ls->main_line, true))
        return;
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

    input_t *input = tunnelInput(t, main, true);
    if (! inputHasItem(input))
    {
        if (! tunnelPayloadPending(winner, true))
            return true; // Main cleanup closes the winner with the rest of the group.
        /* Read EOF can seal the transport while WW still owes an earlier
         * upload. Only an unread suffix would need a new submission. */
        if (! tunnelDispatchAdmitCallback(winner, t))
            return false;
    }
    else if (! tunnelCanSend(t, winner, true))
        return false;

    tunnelCancelNotify(t, winner, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    const uint64_t                   deadline = tunnelFinishTimeMS(t, main) + kCloseDrainTimeoutMs;
    connectionfisherclient_tstate_t *ts       = tunnelGetState(t);
    closeDrainBeginAt(&child->close_drain, &ts->workers[lineGetWID(main)].drains, closeDrainExpired, deadline);
    if (! closeDrainArm(&child->close_drain, getCurrentWorkerLoop()))
    {
        closeDrainEnd(&child->close_drain);
        return false;
    }

    if (inputHasItem(input))
    {
        child->detached_upload = inputTake(input);
        assert(! inputHasItem(input));
    }
    ls->child_lines[child->child_slot] = NULL;
    ls->selected_child                 = NULL;
    ls->open_child_count               = 0;
    child->main_line                   = NULL;
    lineUnref(main);
    tunnelReleaseDownstreamInput(t, winner);
    connectionfisherclientScheduleUploadDrain(child);
    return true;
}

void connectionfisherclientProgress(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    if (ls->role == kConnectionFisherClientRoleMain)
    {
        if (tunnelNotified(t, line, true, kNotifyTurn))
        {
            // A candidate won after main Finish. Transfer the final upload
            // under the protection of the deferred main slot.
            if (connectionfisherclientTransferWinner(t, line))
                tunnelCompleteFinish(t, line);
            else
                tunnelFailLine(t, line);
            return;
        }
        if (tunnelNotified(t, line, false, kNotifyPressure))
            applicationChanged(ls);
        if (tunnelNotified(t, line, true, kNotifyIdle))
            drainPendingUploads(lineGetState(ls->selected_child, t));
        return;
    }
    const bool pressure = tunnelNotified(t, line, true, kNotifyPressure);
    if (pressure)
        transportChanged(ls);
    if (tunnelNotified(t, line, true, kNotifyDelivery | kNotifyWritable))
        drainPendingUploads(ls);
    else if (pressure && ! tunnelConsumerPaused(t, line, true))
        connectionfisherclientScheduleUploadDrain(ls);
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
        tunnelCancelDrain(&ls->selection_timeout);
        if (ls->selected_child != NULL)
        {
            connectionfisherclient_lstate_t *child = lineGetState(ls->selected_child, t);
            discard                          wloopDeferCancel(loop, &child->wake);
        }
    }
    for (close_drain_t *drain = worker->drains; drain != NULL; drain = drain->next)
    {
        connectionfisherclient_lstate_t *child = container_of(drain, connectionfisherclient_lstate_t, close_drain);
        discard                          wloopDeferCancel(loop, &child->wake);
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
static void selectChild(tunnel_t *t, line_t *child, stream_input_t *stream)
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
        if (streamAvailable(stream))
            streamConsume(stream, streamAvailable(stream));
        if (! tunnelRequestTurn(t, main_line, true, true))
            tunnelFailLine(t, main_line);
        return;
    }
    applicationChanged(main_ls);
    transportChanged(ls);

    /* A coalesced body is the first reply. Its submission precedes any
     * request induced by the owner or the independent backlog producer. */
    while (streamAvailable(stream))
    {
        sbuf_t *body = streamTakeBytes(stream, min(streamAvailable(stream), (size_t) kTunnelPayloadHandoffBytes));
        if (! body)
            return;
        tunnelPrevDownstreamPayload(t, main_line, body);
    }
    connectionfisherclientScheduleUploadDrain(ls);
}

void connectionfisherclientReadReply(tunnel_t *t, line_t *child, stream_input_t *stream)
{
    streamDiscardEmpty(stream);
    if (streamAvailable(stream) < kConnectionFisherHandshakeLength)
        return;
    const uint8_t *reply = streamPeek(stream, kConnectionFisherHandshakeLength);
    if (! reply)
        return;
    if (! memoryEqual(reply, kConnectionFisherClientReply, kConnectionFisherHandshakeLength))
    {
        LOGW("ConnectionFisherClient: child line received bytes that do not match the ConnectionFisher reply");
        tunnelFailLine(t, child);
        return;
    }
    streamConsume(stream, kConnectionFisherHandshakeLength);
    selectChild(t, child, stream);
}
