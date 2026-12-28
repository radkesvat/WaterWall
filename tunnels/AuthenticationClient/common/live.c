#include "internal.h"

#include "loggers/network_logger.h"

bool authenticationclientTrackInitialize(authenticationclient_tstate_t *ts)
{
    if (ts->activity == NULL)
        ts->activity = userActivityTrackerCreate();
    return ts->activity != NULL;
}

void authenticationclientTrackTableLocked(authenticationclient_tstate_t *ts)
{
    const size_t count = usersCount(ts->users);
    for (size_t i = 0; i < count; ++i)
        userActivityAttach(ts->activity, usersGetAt(ts->users, i));
}

static void liveDiscardWindow(authenticationclient_live_t *live)
{
    if (wloopDeferPending(&live->continuation))
        discard wloopDeferCancel(getWorkerLoop(0), &live->continuation);
    memoryFree(live->rows);
    live->rows  = NULL;
    live->count = live->position = 0;
    live->part                   = 0;
    live->pending                = false;
}

void authenticationclientLiveClose(authenticationclient_tstate_t *ts)
{
    authenticationclient_live_t *live = &ts->live;
    wtimerDeleteAndClear(&live->timer);
    liveDiscardWindow(live);
    *live = (authenticationclient_live_t) {0};
}

/* The window has only local unsigned scalar values. Bound a tuple by four
 * quoted 20-digit values, three ten-digit gauges and JSON punctuation. */
enum
{
    kLiveRowBytes      = 128,
    kLiveMetadataBytes = 192
};
_Static_assert(kLiveMetadataBytes + kAuthenticationMaxBatchEntries * kLiveRowBytes <= kAuthenticationLiveMaxPartBytes,
               "live part exceeds the server byte budget");

static char *liveEncodePart(const authenticationclient_live_t *live, size_t stop, uint32_t *length)
{
    const size_t capacity = kLiveMetadataBytes + (stop - live->position) * kLiveRowBytes;
    char        *text     = memoryAllocate(capacity);
    int          n        = snprintf(text,
                     capacity,
                     "{\"seq\":\"%" PRIu64 "\",\"end\":\"%" PRIu64
                     "\",\"duration\":%u,\"elapsed\":%u,\"part\":%u,\"last\":%s,\"rows\":[",
                     live->sequence,
                     live->end_ms,
                     (unsigned) live->interval_ms,
                     (unsigned) live->elapsed_ms,
                     (unsigned) live->part,
                     boolToTrueFalse(stop == live->count));
    if (n < 0 || (size_t) n >= capacity)
        goto fail;
    size_t written = (size_t) n;
    for (size_t i = live->position; i < stop; ++i)
    {
        const user_live_sample_t *sample = &live->rows[i];
        if (sample->connections > UINT32_MAX || sample->unknown_sources > sample->connections ||
            sample->ips > sample->connections - sample->unknown_sources)
            goto fail;
        n = snprintf(text + written,
                     capacity - written,
                     "%s[\"%" PRIu64 "\",\"%" PRIu64 "\",\"%" PRIu64 "\",\"%" PRIu64 "\",%" PRIu64 ",%" PRIu64
                     ",%" PRIu64 "]",
                     i == live->position ? "" : ",",
                     sample->id,
                     sample->membership,
                     sample->raw.u,
                     sample->raw.d,
                     sample->ips,
                     sample->connections,
                     sample->unknown_sources);
        if (n < 0 || (size_t) n >= capacity - written)
            goto fail;
        written += (size_t) n;
    }
    if (capacity - written < 3)
        goto fail;
    memoryCopy(text + written, "]}", 3);
    *length = (uint32_t) (written + 2U);
    return text;
fail:
    memoryFree(text);
    return NULL;
}

static bool liveMayWrite(authenticationclient_tstate_t *ts)
{
    mutexLock(&ts->control_mutex);
    /* Leave room for billing when it has not yet been submitted. An existing
     * unresolved accounting attempt does not gate measurement. */
    const bool ready = authenticationclientRequestMayBeSentLocked(ts, kAuthenticationRequestTypeLive) &&
                       (ts->push_in_flight || ts->pull_in_flight || ts->max_pending_requests == 1 ||
                        ts->pending_count + 1U < ts->max_pending_requests);
    mutexUnlock(&ts->control_mutex);
    return ready;
}

static void liveWritePart(void *context)
{
    tunnel_t                      *t    = context;
    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    authenticationclient_live_t   *live = &ts->live;
    if (! live->pending || ! authenticationclientAdmitControlWork(t) || ! liveMayWrite(ts) ||
        ! authenticationclientCanProduce(t))
        return;
    if (authenticationclientLocalTimeMS() >= live->next_ms)
    {
        liveDiscardWindow(live);
        return;
    }
    const size_t stop = min(live->count, live->position + kAuthenticationMaxBatchEntries);
    uint32_t     length;
    char        *text = liveEncodePart(live, stop, &length);
    if (text == NULL)
    {
        liveDiscardWindow(live);
        return;
    }
    /* Publish progress first. An adjacent server may reply, pause, or retire
     * this session before the request returns. The copied JSON is ours. */
    if (stop == live->count)
        liveDiscardWindow(live);
    else
    {
        live->position = stop;
        ++live->part;
        authenticationclientLiveResume(t);
    }
    discard authenticationclientSendRequest(t, kAuthenticationRequestTypeLive, (const uint8_t *) text, length);
    memoryFree(text);
}

void authenticationclientLiveResume(tunnel_t *t)
{
    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    authenticationclient_live_t   *live = &ts->live;
    if (! live->pending || wloopDeferPending(&live->continuation) || ! liveMayWrite(ts))
        return;
    if (! wloopDefer(getWorkerLoop(0), &live->continuation, liveWritePart, t))
        liveDiscardWindow(live);
}

/* A missed sample has no retry obligation. Do not let a lost Live reply
 * consume a pending slot forever, even when request timeouts are disabled.
 * The ordinary response parser ignores any late, now-stale correlation. */
static bool liveExpireRequests(authenticationclient_tstate_t *ts)
{
    mutexLock(&ts->control_mutex);
    const uint32_t previous = ts->pending_count;
    for (uint32_t i = 0; i < ts->pending_count;)
    {
        if (ts->pending_requests[i].request_type == kAuthenticationRequestTypeLive)
            ts->pending_requests[i] = ts->pending_requests[--ts->pending_count];
        else
            ++i;
    }
    const bool released = previous != ts->pending_count;
    mutexUnlock(&ts->control_mutex);
    return released;
}

void authenticationclientLiveRejected(tunnel_t *t, bool disabled)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (disabled)
        authenticationclientLiveClose(ts);
    else
        liveDiscardWindow(&ts->live);
    if (liveExpireRequests(ts))
        authenticationclientUpdateRequestTimer(t);
}

static void liveTick(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    if (t == NULL)
        return;
    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    authenticationclient_live_t   *live = &ts->live;
    if (! authenticationclientAdmitControlWork(t))
    {
        live->timer = NULL;
        return;
    }
    liveDiscardWindow(live);
    rwlockWriteLock(&ts->users_lock);
    const uint64_t now      = authenticationclientLocalTimeMS();
    const uint32_t interval = live->interval_ms;
    assert(now >= live->next_ms);
    const uint64_t late    = now - live->next_ms;
    const uint64_t elapsed = now - live->previous_ms;
    const uint64_t advance = late - late % interval + interval;
    /* The first boundary discards any pre-session or offline traffic. Every
     * subsequent boundary cuts the same counters even if writes are paused,
     * a report is in flight, or multiple intervals have elapsed. */
    const bool complete =
        live->started && late < interval && elapsed >= (interval + 1U) / 2U && elapsed <= interval + interval / 2U;
    live->started     = ts->users_loaded;
    live->previous_ms = now;
    if (ts->activity != NULL)
    {
        const bool fits =
            userActivityTakeLive(ts->activity, &live->rows, &live->count, complete ? kAuthenticationLiveMaxRows : 0U);
        live->pending = complete && fits;
    }
    rwlockWriteUnlock(&ts->users_lock);
    if (UINT64_MAX - live->end_ms < advance || UINT64_MAX - live->next_ms < advance || live->sequence == UINT64_MAX)
    {
        live->timer = NULL;
        authenticationclientLiveClose(ts);
        return;
    }
    live->end_ms += advance;
    live->next_ms += advance;
    const uint64_t reset_at = authenticationclientLocalTimeMS();
    const uint32_t delay    = reset_at < live->next_ms ? (uint32_t) (live->next_ms - reset_at) : 1U;
    if (! wtimerReset(timer, delay))
    {
        live->timer = NULL;
        authenticationclientLiveClose(ts);
        authenticationclientRequiredWorkFailed(t, "live measurement timer reset");
        return;
    }
    if (live->pending)
    {
        ++live->sequence;
        live->elapsed_ms = (uint32_t) elapsed;
    }
    if (liveExpireRequests(ts))
    {
        authenticationclientUpdateRequestTimer(t);
        authenticationclientResumeSync(t);
    }
    else
        authenticationclientLiveResume(t);
}

bool authenticationclientLiveSession(tunnel_t *t, uint64_t server_ms, uint32_t interval_ms, uint64_t received_at_ms)
{
    assert(currentThreadOwnsWorker(0));
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    authenticationclientLiveClose(ts);
    if (interval_ms == 0 || ts->live_interval_ms == 0)
        return true;
    if (server_ms == 0 || interval_ms < kAuthenticationLiveMinIntervalMs ||
        interval_ms > kAuthenticationLiveMaxIntervalMs)
        return false;
    const uint32_t interval = ts->live_interval_ms == UINT32_MAX ? interval_ms : ts->live_interval_ms;
    if (interval_ms % interval != 0)
    {
        LOGW("AuthenticationClient: live-interval-ms %u does not divide the server grid %u, disabling live reporting",
             (unsigned) interval,
             (unsigned) interval_ms);
        return true;
    }
    const uint64_t now = authenticationclientLocalTimeMS();
    if (now < received_at_ms || UINT64_MAX - server_ms < now - received_at_ms)
        return false;
    const uint64_t projected = server_ms + (now - received_at_ms);
    const uint32_t delay     = interval - (uint32_t) (projected % interval);
    if (UINT64_MAX - now < delay || UINT64_MAX - projected < delay)
        return false;
    authenticationclient_live_t *live = &ts->live;
    live->interval_ms                 = interval;
    live->next_ms                     = now + delay;
    live->end_ms                      = projected + delay - interval;
    live->timer                       = wtimerAddDeadline(getWorkerLoop(0), liveTick, delay);
    if (live->timer == NULL)
    {
        authenticationclientRequiredWorkFailed(t, "live measurement timer");
        return false;
    }
    weventSetUserData(live->timer, t);
    return true;
}
