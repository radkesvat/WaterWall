#include "internal.h"
#include "wendian.h"

#include "loggers/network_logger.h"

bool authenticationclientRequestMayBeSentLocked(authenticationclient_tstate_t *ts, uint8_t request_type)
{
    if (UNLIKELY(ts->stopping || ts->continuity_error || ! ts->write_admitted || ts->write_paused ||
                 ts->pending_count >= ts->max_pending_requests ||
                 (wloopNowMonotonicMS(getWorkerLoop(0)) < authenticationclientRetryNotBeforeLocked(ts)) ||
                 ts->control_line == NULL))
    {
        return false;
    }

    if (request_type == kAuthenticationClientRequestTypeAuthenticate)
    {
        return ! ts->authenticated && ! ts->auth_in_flight;
    }
    if (! ts->authenticated)
    {
        return false;
    }
    if (request_type == kAuthenticationClientRequestTypeGetUsersPage)
    {
        return ! ts->pull_in_flight && ! ts->push_in_flight && ts->pending_batch == NULL &&
               wloopNowMonotonicMS(getWorkerLoop(0)) >= ts->pull_retry_not_before_ms;
    }
    if (request_type == kAuthenticationClientRequestTypePushUserStats)
    {
        return ! ts->journal_failed && ! ts->push_in_flight && ! ts->pull_in_flight && ! ts->staging.active &&
               ts->accounting_epoch[0] != '\0' && (ts->pending_batch != NULL || ! ts->pull_required);
    }
    return true;
}

/* Start a requested traversal only when its first page can be admitted.
 * A later explicit request must survive the active traversal's installation. */
static bool startRequestedPull(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    const bool allowed = ! ts->staging.active &&
                         authenticationclientRequestMayBeSentLocked(ts, kAuthenticationClientRequestTypeGetUsersPage);
    if (allowed)
        ts->pull_requested = false;
    mutexUnlock(&ts->control_mutex);
    if (! allowed)
        return false;
    if (authenticationclientSendUsersPage(t))
        return true;
    mutexLock(&ts->control_mutex);
    ts->pull_requested = true;
    mutexUnlock(&ts->control_mutex);
    return false;
}

/* A replay, a captured debt pass and the unsent suffix of an online pass
 * already own their work. Only a fresh ordinary scan consumes new demand. */
static bool tryReport(tunnel_t *t)
{
    authenticationclient_tstate_t *ts      = tunnelGetState(t);
    const bool                     catchup = authenticationclientHasCatchup(ts);
    mutexLock(&ts->control_mutex);
    const bool fresh   = ts->pending_batch == NULL && ! catchup && ts->push_after_id == 0;
    const bool allowed = (! fresh || ts->push_requested) &&
                         authenticationclientRequestMayBeSentLocked(ts, kAuthenticationClientRequestTypePushUserStats);
    if (allowed && fresh)
    {
        ts->push_requested = false;
        /* Starting a pass consumes only the wakeup. A first observation after
         * this point must be able to request another pass even with periodic
         * billing disabled. The dirty queue owns the observations themselves. */
        if (ts->distributed)
        {
            ts->first_usage_push_requested = false;
            ts->first_usage_push_deferred  = false;
        }
    }
    mutexUnlock(&ts->control_mutex);
    return allowed && authenticationclientSendUsageBatch(t, catchup);
}

/* Worker 0 consumes one unit of synchronization demand per turn. */
static bool driveSync(tunnel_t *t)
{
    if (! authenticationclientCanProduce(t))
        return false;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    const bool authenticated = ts->authenticated;
    const bool notify        = ts->installed_pending && ! ts->installed_in_flight &&
                        authenticationclientRequestMayBeSentLocked(ts, kAuthenticationRequestTypeInstalled);
    if (notify)
        ts->installed_pending = false;
    const bool pull          = ts->pull_requested;
    const bool required      = ts->pull_required || (ts->pull_deferred && pull &&
                                                wloopNowMonotonicMS(getWorkerLoop(0)) >= ts->pull_retry_not_before_ms);
    /* A nonfinal page yields to its already scheduled continuation. */
    const bool continue_page =
        ts->staging.active && (ts->staging.complete || ! tunnelWakePending(&ts->progress_timer)) &&
        authenticationclientRequestMayBeSentLocked(ts, kAuthenticationClientRequestTypeGetUsersPage);
    mutexUnlock(&ts->control_mutex);

    bool reported = false;
    if (! authenticated)
        discard authenticationclientSendAuthenticate(t);
    else if (notify)
    {
        uint8_t revision[8];
        PUT_BE64(revision, ts->policy_revision);
        if (! authenticationclientSendRequest(t, kAuthenticationRequestTypeInstalled, revision, sizeof(revision)))
        {
            mutexLock(&ts->control_mutex);
            ts->installed_pending = ts->authenticated;
            mutexUnlock(&ts->control_mutex);
        }
    }
    else if (ts->pending_batch != NULL)
        reported = tryReport(t);
    else if (ts->staging.active)
    {
        if (continue_page)
            discard authenticationclientSendUsersPage(t);
    }
    else if (required)
        discard startRequestedPull(t);
    else
    {
        if (! ts->catchup_capture_needed || authenticationclientCaptureCatchup(t))
            reported = tryReport(t);
        /* An empty pass or deferred catch-up cannot consume a separate
         * explicit pull request. */
        if (! reported && pull)
            discard startRequestedPull(t);
    }
    authenticationclientScheduleSyncProgress(t);
    return reported;
}

void authenticationclientResumeSync(tunnel_t *t)
{
    discard driveSync(t);
    authenticationclientLiveResume(t);
}

typedef struct
{
    tunnel_t *tunnel;
    bool      pull;
    bool      sent;
} sync_request_t;

static void sendRequestedSync(void *context)
{
    sync_request_t *request = context;
    tunnel_t       *t       = request->tunnel;
    if (! request->pull)
        request->sent = driveSync(t);
    else if (authenticationclientCanProduce(t))
    {
        request->sent = startRequestedPull(t);
        if (! request->sent)
            authenticationclientScheduleSyncProgress(t);
    }
}

// Worker 0 can receive a public request from inside a different flow.
// Latch demand first so a busy slot can resume it on the next sync turn.
static bool requestSync(tunnel_t *t, bool pull)
{
    assert(currentThreadOwnsWorker(0));
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    if (pull)
        ts->pull_requested = true;
    else
        ts->push_requested = true;
    mutexUnlock(&ts->control_mutex);
    if (! ts->control_line)
        return false;
    sync_request_t request = {.tunnel = t, .pull = pull};
    if (tunnelRunCallback(t, ts->control_line, sendRequestedSync, &request) == kTunnelCallbackBusy)
        authenticationclientScheduleSyncProgress(t);
    return request.sent;
}

bool authenticationclientSendGetAllUsers(tunnel_t *t)
{
    return requestSync(t, true);
}

bool authenticationclientSendPushUserStats(tunnel_t *t)
{
    return requestSync(t, false);
}

static void pingControl(void *context)
{
    tunnel_t                      *t  = context;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (authenticationclientCloseTimedOutControlLine(t))
        return;

    mutexLock(&ts->control_mutex);
    const bool write_admitted = ts->write_admitted;
    const bool authenticated  = ts->authenticated;
    mutexUnlock(&ts->control_mutex);

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: ping timer tick write-admitted=%s authenticated=%s",
             boolToTrueFalse(write_admitted),
             boolToTrueFalse(authenticated));
    }

    if (! write_admitted)
        return;
    if (authenticated)
    {
        discard authenticationclientSendPing(t);
    }
    else
    {
        discard authenticationclientSendAuthenticate(t);
    }
}

void authenticationclientPingTimerCallback(wtimer_t *timer)
{
    tunnel_t                      *t  = weventGetUserdata(timer);
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (ts->control_line)
        discard tunnelRunRoot(t, ts->control_line, pingControl, t);
    else
        authenticationclientScheduleReconnect(t);
}

/* Deadlines use monotonic milliseconds (microseconds / 1000). A disabled
 * job stays out of the minimum and never advances. */
static bool takeDueJob(uint64_t now, uint64_t *deadline, uint32_t interval)
{
    if (now < *deadline)
        return false;
    assert(interval != 0);
    /* Missed periods coalesce into one request without shifting the cadence. */
    *deadline = now + interval - ((now - *deadline) % interval);
    return true;
}

bool authenticationclientStartSyncTimer(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (ts->sync_timer != NULL || (ts->pull_interval_ms == 0 && ts->push_interval_ms == 0))
        return true;
    const uint64_t now    = authenticationclientLocalTimeMS();
    ts->next_pull_sync_ms = ts->pull_interval_ms ? now + ts->pull_interval_ms : UINT64_MAX;
    ts->next_push_sync_ms = ts->push_interval_ms ? now + ts->push_interval_ms : UINT64_MAX;
    const uint32_t delay  = (uint32_t) (min(ts->next_pull_sync_ms, ts->next_push_sync_ms) - now);
    ts->sync_timer        = wtimerAddDeadline(getWorkerLoop(0), authenticationclientSyncTimerCallback, delay);
    if (ts->sync_timer == NULL)
    {
        authenticationclientRequiredWorkFailed(t, "sync timer");
        return false;
    }
    weventSetUserData(ts->sync_timer, t);
    return true;
}

static void syncControl(void *context)
{
    tunnel_t *t = context;
    if (! authenticationclientCloseTimedOutControlLine(t))
        authenticationclientResumeSync(t);
}

void authenticationclientSyncTimerCallback(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    if (t == NULL)
        return;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    const uint64_t                 now      = authenticationclientLocalTimeMS();
    const bool                     push_due = takeDueJob(now, &ts->next_push_sync_ms, ts->push_interval_ms);
    const bool                     pull_due = takeDueJob(now, &ts->next_pull_sync_ms, ts->pull_interval_ms);
    const uint64_t                 next     = min(ts->next_pull_sync_ms, ts->next_push_sync_ms);
    if (! wtimerReset(timer, (uint32_t) (next - now)))
    {
        ts->sync_timer = NULL;
        authenticationclientRequiredWorkFailed(t, "sync timer reset");
        return;
    }
    if (! push_due && ! pull_due)
        return;

    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    const bool changed =
        ts->pull_interval_ms != 0 && ts->remote_revision_generation != 0 &&
        (ts->local_revision_generation == 0 || ts->remote_config_revision != ts->local_config_revision);
    const bool pull = ! ts->staging.active && ! ts->pull_in_flight &&
                      (ts->distributed ? ! ts->users_loaded : (pull_due || ! ts->users_loaded || changed));
    rwlockReadUnlock(&ts->users_lock);
    ts->push_requested |= push_due;
    ts->pull_requested |= pull;
    mutexUnlock(&ts->control_mutex);
    if (ts->verbose)
        LOGD("AuthenticationClient: periodic synchronization push=%s pull=%s",
             boolToTrueFalse(push_due),
             boolToTrueFalse(pull));
    if ((push_due || pull) && ts->control_line)
        discard tunnelRunRoot(t, ts->control_line, syncControl, t);
}
