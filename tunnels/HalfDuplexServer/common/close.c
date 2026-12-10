#include "structure.h"

#include "loggers/network_logger.h"

static hmap_cons_t_iter waitingUpload(halfduplexserver_tstate_t *ts, halfduplexserver_lstate_t *ls)
{
    hmap_cons_t_iter it = hmap_cons_t_find(&ts->upload_line_map, ls->pair_id);
    if (UNLIKELY(it.ref == hmap_cons_t_end(&ts->upload_line_map).ref || it.ref->second != ls))
    {
        LOGF("HalfDuplexServer: waiting upload missing from its rendezvous table");
        abortProgramNow(1);
    }
    return it;
}

static void cancelDetachedUpload(halfduplexserver_detached_upload_t *upload, const char *reason)
{
    halfduplexserver_tstate_t *ts = tunnelGetState(upload->owner);
    halfduplexserver_lstate_t *ls = &upload->entry;
    mutexLock(&ts->pending_line_maps_mutex);
    hmap_cons_t_erase_at(&ts->upload_line_map, waitingUpload(ts, ls));
    --ts->detached_count;
    ts->detached_charge -= upload->charge;
    mutexUnlock(&ts->pending_line_maps_mutex);

    closeDrainEnd(&ls->close_drain);
    LOGW(
        "HalfDuplexServer: %s with %u undelivered upload bytes", reason, sbufGetLength(ls->buffering) - kHLFDIntroSize);
    bufferpoolReuseBuffer(ls->startup_pool, ls->buffering);
    memoryFree(upload);
}

static void detachedUploadExpired(close_drain_t *drain)
{
    halfduplexserver_lstate_t *ls = container_of(drain, halfduplexserver_lstate_t, close_drain);
    cancelDetachedUpload(container_of(ls, halfduplexserver_detached_upload_t, entry), "detached upload timed out");
}

void halfduplexserverDiscardWaitingUpload(tunnel_t *t, line_t *line)
{
    halfduplexserver_tstate_t *ts = tunnelGetState(halfduplexserverOwner(t));
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    mutexLock(&ts->pending_line_maps_mutex);
    hmap_cons_t_erase_at(&ts->upload_line_map, waitingUpload(ts, ls));
    mutexUnlock(&ts->pending_line_maps_mutex);
    lineReuseBuffer(line, ls->buffering);
    ls->buffering = NULL;
    halfduplexserverLinestateDestroy(ls);
}

void halfduplexserverDetachWaitingUpload(tunnel_t *t, line_t *line)
{
    const uint64_t             deadline = getHRTimeUs() / 1000U + kCloseDrainTimeoutMs;
    tunnel_t                  *owner    = halfduplexserverOwner(t);
    halfduplexserver_tstate_t *ts       = tunnelGetState(owner);
    halfduplexserver_lstate_t *ls       = lineGetState(line, t);
    const wid_t                wid      = lineGetWID(line);
    wloop_t                   *loop     = getWorkerLoop(wid);
    const size_t               charge   = sbufGetQueueCharge(ls->buffering);
    mutexLock(&ts->pending_line_maps_mutex);
    hmap_cons_t_iter it = waitingUpload(ts, ls);
    if (! wloopNormalDispatchAllowed(loop) || ts->detached_count >= kHalfDuplexServerDetachedUploads ||
        charge > kHalfDuplexServerDetachedCharge - ts->detached_charge)
    {
        hmap_cons_t_erase_at(&ts->upload_line_map, it);
        mutexUnlock(&ts->pending_line_maps_mutex);
        LOGW("HalfDuplexServer: detached upload admission refused with %u undelivered upload bytes",
             sbufGetLength(ls->buffering) - kHLFDIntroSize);
        lineReuseBuffer(line, ls->buffering);
        ls->buffering = NULL;
        halfduplexserverLinestateDestroy(ls);
        return;
    }

    halfduplexserver_detached_upload_t *upload = memoryAllocate(sizeof(*upload));
    *upload        = (halfduplexserver_detached_upload_t) {.entry  = {.buffering    = ls->buffering,
                                                                      .state        = kCsUploadDetached,
                                                                      .pair_id      = ls->pair_id,
                                                                      .startup_pool = lineGetBufferPool(line)},
                                                           .owner  = owner,
                                                           .worker = wid,
                                                           .charge = charge};
    ls->buffering  = NULL;
    it.ref->second = &upload->entry;
    ++ts->detached_count;
    ts->detached_charge += charge;
    closeDrainBeginAt(&upload->entry.close_drain, &ts->drains[wid], detachedUploadExpired, deadline);
    mutexUnlock(&ts->pending_line_maps_mutex);

    halfduplexserverLinestateDestroy(ls);
    if (! closeDrainArm(&upload->entry.close_drain, loop))
        cancelDetachedUpload(upload, "detached upload timer refused");
}

void halfduplexserverDetachTransport(tunnel_t *t, line_t *line)
{
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->state == kCsUploadDirect || ls->state == kCsDownloadDirect);
    assert(ls->main_line != NULL && ls->buffering == NULL);
    ls->upload_line     = ls->state == kCsUploadDirect ? line : NULL;
    ls->download_line   = ls->state == kCsDownloadDirect ? line : NULL;
    ls->main_line       = NULL;
    ls->upload_tunnel   = NULL;
    ls->download_tunnel = NULL;
    ls->state           = kCsTransportFinishPending;
}

void halfduplexserverFinishPendingTransport(tunnel_t *t, line_t *line)
{
    if (! lineIsAlive(line))
        return;
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    if (ls->state != kCsTransportFinishPending)
        return;

    halfduplexserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, line);
}

static void finishPendingTransportDrain(close_drain_t *drain)
{
    halfduplexserver_lstate_t *ls   = container_of(drain, halfduplexserver_lstate_t, close_drain);
    line_t                    *line = ls->upload_line != NULL ? ls->upload_line : ls->download_line;
    halfduplexserverFinishPendingTransport(ls->ingress_tunnel, line);
}

void halfduplexserverScheduleTransportFinish(tunnel_t *t, line_t *line, bool may_finish_inline)
{
    assert(lineIsOnCurrentWorker(line));
    const wid_t wid = lineGetWID(line);
    if (! lineIsAlive(line))
        return;
    /* A peer Finish can clear the ingress slot while its borrowed line stays live. */
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    if (ls->state != kCsTransportFinishPending)
        return;

    /* A remote transport has already moved through its ingress PipeTunnel before matching.
     * Register the obligation before posting. Stop can settle it after cancellation. */
    halfduplexserver_tstate_t *ts       = tunnelGetState(halfduplexserverOwner(t));
    const uint32_t             delay_ms = 1;
    closeDrainBeginAt(
        &ls->close_drain, &ts->drains[wid], finishPendingTransportDrain, getHRTimeUs() / 1000U + delay_ms);
    const line_task_submit_result_e result = lineScheduleTask(line, halfduplexserverFinishPendingTransport, t, NULL);
    if (result == kLineTaskSubmitAcceptedAsync)
        return;
    assert(result == kLineTaskSubmitRejectedSettled);

    if (may_finish_inline)
    {
        /* The service and both links were already retired before notifying either transport.
         * This callback can close another transport, but none can reach the retired service. */
        halfduplexserverFinishPendingTransport(t, line);
        return;
    }

    /* A middle tunnel can still be closing the originating transport while the client
     * retains its attachment. Deliver the sibling notification on a later loop turn. */
    ls->close_drain.timer = wtimerAddDeadline(getWorkerLoop(wid), closeDrainTimerCallback, delay_ms);
    if (ls->close_drain.timer != NULL)
        weventSetUserData(ls->close_drain.timer, &ls->close_drain);
}

void halfduplexserverCloseService(tunnel_t *t, line_t *main, bool send_finish, const char *reason)
{
    halfduplexserver_lstate_t *ls       = lineGetState(main, t);
    line_t                    *download = ls->download_line;
    tunnel_t                  *ingress  = ls->download_tunnel;
    lineRef(main);
    if (download != NULL)
    {
        lineRef(download);
        halfduplexserver_lstate_t *download_ls = lineGetState(download, ingress);
        discard                    download_ls;
        assert(download_ls->state == kCsDownloadDirect && download_ls->main_line == main &&
               download_ls->upload_line == NULL);
        /* The service callback can retire the borrowed download while its line stays alive. */
        halfduplexserverDetachTransport(ingress, download);
    }
    if (reason != NULL)
    {
        const size_t initial = ls->startup_initial != NULL ? sbufGetLength(ls->startup_initial) : 0;
        LOGW("HalfDuplexServer: %s with %zu undelivered upload bytes",
             reason,
             initial + bufferqueueGetLength(&ls->startup_pending));
    }
    halfduplexserverLinestateDestroy(ls);
    if (send_finish)
        tunnelNextUpStreamFinish(t, main);
    lineDestroy(main);
    if (download != NULL)
    {
        /* The client may react to download Finish by finishing the original upload
         * through a middle tunnel whose close is still executing. */
        halfduplexserverScheduleTransportFinish(ingress, download, false);
        lineUnref(download);
    }
    lineUnref(main);
}

static void serviceCloseExpired(close_drain_t *drain)
{
    halfduplexserver_lstate_t *ls = container_of(drain, halfduplexserver_lstate_t, close_drain);
    halfduplexserverCloseService(ls->ingress_tunnel, ls->main_line, true, "service close drain timed out");
}

void halfduplexserverBeginServiceClose(tunnel_t *t, line_t *main, uint64_t deadline_ms)
{
    halfduplexserver_lstate_t *ls   = lineGetState(main, t);
    halfduplexserver_tstate_t *ts   = tunnelGetState(t);
    close_drain_t            **head = &ts->drains[lineGetWID(main)];
    ls->ingress_tunnel              = t;
    if (deadline_ms == 0)
        closeDrainBegin(&ls->close_drain, head, serviceCloseExpired);
    else
        closeDrainBeginAt(&ls->close_drain, head, serviceCloseExpired, deadline_ms);
}

static void serviceCloseStart(wtimer_t *timer)
{
    close_drain_t *drain = weventGetUserdata(timer);
    assert(drain != NULL && drain->timer == timer);
    halfduplexserver_lstate_t *ls = container_of(drain, halfduplexserver_lstate_t, close_drain);
    assert(ls->close_start_pending);
    drain->timer            = NULL;
    ls->close_start_pending = false;
    halfduplexserverPumpClose(ls->ingress_tunnel, ls->main_line);
}

void halfduplexserverStartUploadCloseDrain(tunnel_t *t, line_t *main)
{
    halfduplexserver_lstate_t *ls = lineGetState(main, t);
    assert(closeDrainIsActive(&ls->close_drain) && ! ls->close_start_pending && ls->close_drain.timer == NULL);
    if (ls->startup_initial == NULL && bufferqueueGetEntryCount(&ls->startup_pending) == 0)
    {
        halfduplexserverPumpClose(t, main);
        return;
    }

    /* The upload's originating close may still be unwinding. Retained service
     * output can produce a response through its surviving download. Start that
     * work on a later owner-loop turn, even if Resume arrives in the meantime.
     * Refused timer admission leaves the registered drain for worker Stop. */
    ls->close_start_pending = true;
    ls->close_drain.timer   = wtimerAddDeadline(getWorkerLoop(lineGetWID(main)), serviceCloseStart, 1);
    if (ls->close_drain.timer != NULL)
        weventSetUserData(ls->close_drain.timer, &ls->close_drain);
}

void halfduplexserverPumpClose(tunnel_t *t, line_t *main)
{
    halfduplexserver_lstate_t *ls = lineGetState(main, t);
    if (! closeDrainIsActive(&ls->close_drain) || ls->close_start_pending || ls->startup_initializing ||
        ls->startup_dispatching || ls->handoff_depth != 0)
        return;

    wloop_t *loop = getWorkerLoop(lineGetWID(main));
    lineRef(main);
    ++ls->handoff_depth;
    // Ending the service drain also destroys the owned line before returning.
    while (lineIsAlive(main))
    {
        if (ls->startup_initial == NULL && bufferqueueGetEntryCount(&ls->startup_pending) == 0)
        {
            halfduplexserverCloseService(t, main, true, NULL);
            break;
        }
        if (closeDrainTimeRemaining(&ls->close_drain) == 0 || ! wloopNormalDispatchAllowed(loop))
        {
            halfduplexserverCloseService(t, main, true, "service close drain deadline or worker admission ended");
            break;
        }
        if (ls->next_paused)
        {
            --ls->handoff_depth;
            if (! closeDrainArm(&ls->close_drain, loop))
                halfduplexserverCloseService(t, main, true, "service close drain timer refused");
            break;
        }
        sbuf_t *buf         = ls->startup_initial;
        ls->startup_initial = NULL;
        if (buf == NULL)
            buf = bufferqueuePopFront(&ls->startup_pending);
        tunnelNextUpStreamPayload(t, main, buf);
    }
    lineUnref(main);
}

void halfduplexserverSendServicePayload(tunnel_t *t, line_t *main, sbuf_t *buf)
{
    halfduplexserver_lstate_t *ls = lineGetState(main, t);
    lineRef(main);
    ++ls->handoff_depth;
    tunnelNextUpStreamPayload(t, main, buf);
    if (lineIsAlive(main))
    {
        --ls->handoff_depth;
        halfduplexserverPumpClose(t, main);
    }
    lineUnref(main);
}

void halfduplexserverQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                    context;
    halfduplexserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    for (close_drain_t *drain = ts->drains[wid]; drain != NULL; drain = drain->next)
        closeDrainCancelTimer(drain);
}

void halfduplexserverStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                    context;
    halfduplexserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    while (ts->drains[wid] != NULL)
    {
        halfduplexserver_lstate_t *ls = container_of(ts->drains[wid], halfduplexserver_lstate_t, close_drain);
        if (ls->state == kCsUploadDetached)
            cancelDetachedUpload(container_of(ls, halfduplexserver_detached_upload_t, entry),
                                 "worker stopped with a detached upload");
        else if (ls->state == kCsTransportFinishPending)
            finishPendingTransportDrain(&ls->close_drain);
        else
            halfduplexserverCloseService(t, ls->main_line, true, "worker stopped during service close drain");
    }
}
