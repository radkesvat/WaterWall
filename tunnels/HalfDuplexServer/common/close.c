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
    LOGW("HalfDuplexServer: %s with %zu undelivered upload bytes", reason, bufferqueueGetLength(&ls->detached));
    bufferqueueDestroy(&ls->detached);
    memoryFree(upload);
}

static void detachedUploadExpired(close_drain_t *drain)
{
    halfduplexserver_lstate_t *ls = container_of(drain, halfduplexserver_lstate_t, close_drain);
    cancelDetachedUpload(container_of(ls, halfduplexserver_detached_upload_t, entry), "detached upload timed out");
}

// Finish transfers only the delivered suffix. The queue is sealed at
// creation and belongs to the surviving owner until replay or cleanup.
bool halfduplexserverTakeDetachedUpload(tunnel_t *t, line_t *line, buffer_queue_t *queue)
{
    assert(bufferqueueGetEntryCount(queue) == 0);
    stream_input_t *stream = inputStream(tunnelInput(t, line, true));
    while (streamAvailable(stream))
    {
        sbuf_t *piece = streamTakeBytes(stream, MIN_SIZE(streamAvailable(stream), kTunnelPayloadHandoffBytes));
        if (! piece)
            return false;
        if (! bufferqueueTryPushBack(queue, &piece))
        {
            lineReuseBuffer(line, piece);
            tunnelFailLine(t, line);
            return false;
        }
    }
    return true;
}

void halfduplexserverDetachWaitingUpload(tunnel_t *t, line_t *line)
{
    const uint64_t             deadline = tunnelFinishTimeMS(t, line) + kCloseDrainTimeoutMs;
    tunnel_t                  *owner    = halfduplexserverOwner(t);
    halfduplexserver_tstate_t *ts       = tunnelGetState(owner);
    halfduplexserver_lstate_t *ls       = lineGetState(line, t);
    const wid_t                wid      = lineGetWID(line);
    wloop_t                   *loop     = getWorkerLoop(wid);
    if (wloopIsQuiescing(loop))
        return;
    buffer_queue_t detached;
    bufferqueueInitEmpty(&detached);
    if (! halfduplexserverTakeDetachedUpload(t, line, &detached))
    {
        bufferqueueDestroy(&detached);
        return;
    }
    const size_t charge = bufferqueueGetCharge(&detached);
    mutexLock(&ts->pending_line_maps_mutex);
    hmap_cons_t_iter it = waitingUpload(ts, ls);
    if (ts->detached_count >= kHalfDuplexServerDetachedUploads ||
        charge > kHalfDuplexServerDetachedCharge - ts->detached_charge)
    {
        mutexUnlock(&ts->pending_line_maps_mutex);
        LOGW("HalfDuplexServer: detached upload admission refused with %zu undelivered upload bytes",
             bufferqueueGetLength(&detached));
        bufferqueueDestroy(&detached);
        tunnelFailLine(t, line);
        return;
    }

    halfduplexserver_detached_upload_t *upload = memoryAllocate(sizeof(*upload));
    *upload                                    = (halfduplexserver_detached_upload_t) {
                                           .entry  = {.detached = detached, .state = kCsUploadDetached, .pair_id = ls->pair_id},
                                           .owner  = owner,
                                           .worker = wid,
                                           .charge = charge};
    ls->state                                  = kCsTransportFinishPending;
    it.ref->second = &upload->entry;
    ++ts->detached_count;
    ts->detached_charge += charge;
    closeDrainBeginAt(&upload->entry.close_drain, &ts->workers[wid].drains, detachedUploadExpired, deadline);
    mutexUnlock(&ts->pending_line_maps_mutex);

    if (! closeDrainArm(&upload->entry.close_drain, loop))
    {
        cancelDetachedUpload(upload, "detached upload timer refused");
        tunnelFailLine(t, line);
    }
}

void halfduplexserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    if (ls->state == kCsUploadInTable || ls->state == kCsDownloadInTable)
    {
        halfduplexserver_tstate_t *ts  = tunnelGetState(halfduplexserverOwner(t));
        hmap_cons_t               *map = ls->state == kCsUploadInTable ? &ts->upload_line_map : &ts->download_line_map;
        mutexLock(&ts->pending_line_maps_mutex);
        hmap_cons_t_iter it = hmap_cons_t_find(map, ls->pair_id);
        if (UNLIKELY(it.ref == hmap_cons_t_end(map).ref || it.ref->second != ls))
        {
            LOGF("HalfDuplexServer: pending transport lost its rendezvous entry");
            abortProgramNow(1);
        }
        hmap_cons_t_erase_at(map, it);
        mutexUnlock(&ts->pending_line_maps_mutex);
    }
    else if (reason == kLineCleanupAbort && ls->main_line != NULL &&
             (ls->state == kCsService || ls->state == kCsUploadDirect || ls->state == kCsDownloadDirect))
        halfduplexserverCloseGroup(t, ls->main_line, line, "required member failed");

    halfduplexserverLinestateDestroy(ls);
}

static void detachTransport(tunnel_t *t, line_t *line)
{
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->state == kCsUploadDirect || ls->state == kCsDownloadDirect);
    assert(ls->main_line != NULL && ls->ingress_tunnel == t);
    if (ls->state == kCsUploadDirect)
        tunnelCancelNotify(t, line, true, kNotifyTurn);
    ls->upload_line   = ls->state == kCsUploadDirect ? line : NULL;
    ls->download_line = ls->state == kCsDownloadDirect ? line : NULL;
    ls->main_line     = NULL;
    ls->upload_tunnel = ls->download_tunnel = NULL;
    ls->state                               = kCsTransportFinishPending;
}

static void finishPendingTransport(void *userdata)
{
    halfduplexserver_lstate_t *ls   = userdata;
    line_t                    *line = ls->upload_line != NULL ? ls->upload_line : ls->download_line;
    tunnelCloseFrom(ls->ingress_tunnel, line);
}

static void transportCloseDrain(close_drain_t *drain)
{
    finishPendingTransport(container_of(drain, halfduplexserver_lstate_t, close_drain));
}

static void notifyTransport(tunnel_t *actor, tunnel_t *t, line_t *line, bool defer, bool allow_fallback)
{
    if (! lineCanStartWork(line, t))
        return;
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->state == kCsTransportFinishPending);
    if (! defer && t == actor)
    {
        tunnelCloseFrom(t, line);
        return;
    }
    /* A secondary is a different tunnel. Its own callback must initiate
     * retirement, even when both halves now share the same worker. */
    halfduplexserver_tstate_t *ts = tunnelGetState(halfduplexserverOwner(t));
    closeDrainBegin(&ls->close_drain, &ts->workers[lineGetWID(line)].drains, transportCloseDrain);
    if (! wloopDefer(getCurrentWorkerLoop(), &ls->close_deferred, finishPendingTransport, ls) && t == actor &&
        allow_fallback)
        tunnelCloseFrom(t, line);
    /* Otherwise Stop still owns the entry. Independent Finish cancels it. */
}

static void finishPendingService(void *userdata)
{
    halfduplexserver_lstate_t *ls = userdata;
    tunnelCloseFrom(ls->ingress_tunnel, ls->main_line);
}

/* Close admission on all three lines before notifying the first neighbor.
 * A Finish received on one line owns that slot. Sibling requests can lose
 * to an earlier Finish and then only the receiver cleans up. */
void halfduplexserverCloseGroup(tunnel_t *actor, line_t *main, line_t *finished, const char *reason)
{
    tunnel_t                  *owner = halfduplexserverOwner(actor);
    halfduplexserver_lstate_t *ls    = lineGetState(main, owner);
    assert(ls->state == kCsService);
    line_t    *upload = ls->upload_line, *download = ls->download_line;
    tunnel_t  *up = ls->upload_tunnel, *down = ls->download_tunnel;
    const bool service_finished = finished == main;
    if (reason != NULL)
    {
        LOGW("HalfDuplexServer: %s with %zu undelivered upload bytes",
             reason,
             upload ? tunnelInputBytes(up, upload, true) : bufferqueueGetLength(&ls->detached));
    }
    if (upload)
    {
        lineRef(upload);
        detachTransport(up, upload);
    }
    if (download)
    {
        lineRef(download);
        tunnelCancelNotify(down, download, false, kNotifyPressure);
        detachTransport(down, download);
    }
    ls->upload_line = ls->download_line = NULL;
    ls->upload_tunnel = ls->download_tunnel = NULL;
    ls->state                               = kCsServiceFinishPending;
    tunnelCancelNotify(owner, main, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    if (wloopDeferPending(&ls->close_deferred))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->close_deferred);
    closeDrainEnd(&ls->close_drain);

    if (! service_finished)
    {
        if (reason != NULL)
            tunnelFailLine(owner, main);
        else if (owner == actor)
            tunnelCloseFrom(owner, main);
        else
            discard wloopDefer(getCurrentWorkerLoop(), &ls->close_deferred, finishPendingService, ls);
    }
    if (download != NULL)
    {
        if (download != finished)
        {
            if (reason != NULL)
                tunnelFailLine(down, download);
            else
                notifyTransport(actor, down, download, ! service_finished, false);
        }
        lineUnref(download);
    }
    if (upload != NULL)
    {
        if (upload != finished)
        {
            if (reason != NULL)
                tunnelFailLine(up, upload);
            else
                notifyTransport(actor, up, upload, finished != NULL, service_finished);
        }
        lineUnref(upload);
    }
}

static void serviceCloseExpired(close_drain_t *drain)
{
    halfduplexserver_lstate_t *ls = container_of(drain, halfduplexserver_lstate_t, close_drain);
    halfduplexserverCloseGroup(ls->ingress_tunnel, ls->main_line, NULL, "service close drain timed out");
}

void halfduplexserverBeginServiceClose(tunnel_t *t, line_t *main, uint64_t deadline_ms)
{
    halfduplexserver_lstate_t *ls = lineGetState(main, t);
    /* Active and detached services share the owner's line inventory. */
    closeDrainBeginAt(&ls->close_drain, NULL, serviceCloseExpired, deadline_ms);
}

void halfduplexserverQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    halfduplexserver_tstate_t *ts     = tunnelGetState(t);
    halfduplexserver_worker_t *worker = &ts->workers[wid];
    for (halfduplexserver_lstate_t *ls = worker->services; ls != NULL; ls = ls->next_service)
    {
        discard wloopDeferCancel(getWorkerLoop(wid), &ls->close_deferred);
        closeDrainCancelTimer(&ls->close_drain);
    }
    for (close_drain_t *drain = worker->drains; drain != NULL; drain = drain->next)
    {
        halfduplexserver_lstate_t *ls = container_of(drain, halfduplexserver_lstate_t, close_drain);
        discard                    wloopDeferCancel(getWorkerLoop(wid), &ls->close_deferred);
        closeDrainCancelTimer(drain);
    }
}

void halfduplexserverStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    halfduplexserver_tstate_t *ts     = tunnelGetState(t);
    halfduplexserver_worker_t *worker = &ts->workers[wid];
    while (worker->services != NULL)
    {
        halfduplexserver_lstate_t *ls = worker->services;
        if (ls->state == kCsServiceFinishPending)
            finishPendingService(ls);
        else
            halfduplexserverCloseGroup(t, ls->main_line, NULL, "worker stopped");
    }
    while (worker->drains != NULL)
    {
        halfduplexserver_lstate_t *ls = container_of(worker->drains, halfduplexserver_lstate_t, close_drain);
        if (ls->state == kCsUploadDetached)
            cancelDetachedUpload(container_of(ls, halfduplexserver_detached_upload_t, entry),
                                 "worker stopped with a detached upload");
        else
        {
            assert(ls->state == kCsTransportFinishPending);
            finishPendingTransport(ls);
        }
    }
}
