#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexclientEndPair(halfduplexclient_pair_t *pair, const char *reason)
{
    assert(! pair->ending);
    pair->ending = true;
    *pair->link  = pair->next;
    if (pair->next != NULL)
        pair->next->link = pair->link;
    if (wloopDeferPending(&pair->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &pair->wake);
    closeDrainEnd(&pair->deadline);
    if (reason != NULL)
        LOGW("HalfDuplexClient: %s with %zu undelivered upload bytes",
             reason,
             pair->main              ? tunnelInputBytes(pair->tunnel, pair->main, true)
             : pair->detached_upload ? (size_t) sbufGetLength(pair->detached_upload)
                                     : 0);
    halfduplexclientDiscardUpload(pair);

    // Revoke the whole association before the first sibling notification.
    // Older queued callbacks still own their slot until Finish or cleanup.
    tunnel_t *t       = pair->tunnel;
    line_t   *lines[] = {pair->upload, pair->download, pair->main};
    pair->upload = pair->download = pair->main = NULL;
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
        if (lines[i] != NULL)
            lineRef(lines[i]);
    halfduplexclientReleasePair(pair);
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        if (lines[i] == NULL)
            continue;
        if (reason != NULL)
            tunnelFailLine(t, lines[i]);
        else if (lineCanStartWork(lines[i], t))
            tunnelCloseFrom(t, lines[i]);
        lineUnref(lines[i]);
    }
}

static void closeDrainExpired(close_drain_t *drain)
{
    halfduplexclientEndPair(container_of(drain, halfduplexclient_pair_t, deadline), "close drain timed out");
}

bool halfduplexclientBeginDrain(halfduplexclient_pair_t *pair, uint64_t deadline)
{
    // A departed application cannot continue holding the download.
    tunnelCancelNotify(pair->tunnel, pair->upload, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    tunnelCancelNotify(pair->tunnel, pair->download, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    tunnelReleaseDownstreamInput(pair->tunnel, pair->download);
    closeDrainBeginAt(&pair->deadline, NULL, closeDrainExpired, deadline);
    if (! closeDrainArm(&pair->deadline, getCurrentWorkerLoop()))
    {
        halfduplexclientEndPair(pair, "close drain timer refused");
        return false;
    }
    halfduplexclientSchedulePump(pair);
    return true;
}

void halfduplexclientQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                    context;
    halfduplexclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    for (halfduplexclient_pair_t *pair = ts->pairs[wid]; pair != NULL; pair = pair->next)
    {
        discard wloopDeferCancel(getWorkerLoop(wid), &pair->wake);
        closeDrainCancelTimer(&pair->deadline);
    }
}

void halfduplexclientStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                    context;
    halfduplexclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    while (ts->pairs[wid] != NULL)
        halfduplexclientEndPair(ts->pairs[wid], "worker stopped");
}
