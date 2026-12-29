#include "internal.h"
#include "tunnel_progress.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

static void authenticationclientClearSessionLocked(authenticationclient_tstate_t *ts);

void authenticationclientResetFirstUsagePushRuntime(tunnel_t *t);

static void authenticationclientClearSessionLocked(authenticationclient_tstate_t *ts)
{
    memoryZero(ts->token, sizeof(ts->token));
    ts->brotli_negotiated = false;
    ts->installed_pending = ts->installed_in_flight = ts->resume_policy = false;
    ts->resume_through                                                  = 0;
    ts->stream_correlation                                              = 0;
    ts->authenticated  = false;
    ts->auth_in_flight = false;
    ts->pull_in_flight = false;
    ts->push_in_flight = false;
    ts->pull_requested = true;
    ts->pull_required  = true;
}

void authenticationclientResetFirstUsagePushRuntime(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    rwlockReadLock(&ts->users_lock);
    if (ts->users != NULL)
    {
        usersResetFirstUsagePushRequests(ts->users);
    }
    rwlockReadUnlock(&ts->users_lock);
}

bool authenticationclientAdmitControlWork(tunnel_t *t)
{
    /* Only worker 0 can replace this generation. An independent wake
     * must check it before consuming demand or reserving a request. */
    assert(currentThreadOwnsWorker(0));
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    return ts->control_line && tunnelDispatchAdmitCallback(ts->control_line, t);
}

/* Only the control worker admits production. Publish a parked turn to
 * status and first-use callers without exposing owner-local line state. */
bool authenticationclientCanProduce(tunnel_t *t)
{
    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    line_t                        *line = ts->control_line;
    if (! line || ! ts->write_admitted || ts->write_paused)
        return false;
    const tunnel_progress_t progress = tunnelProduceUpstream(t, line);
    if (progress == kTunnelFlowWaiting)
    {
        mutexLock(&ts->control_mutex);
        ts->write_paused = true;
        mutexUnlock(&ts->control_mutex);
    }
    return progress == kTunnelFlowProceed;
}

void authenticationclientRetryControl(tunnel_t *t, line_t *line)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    assert(line == ts->control_line);
    authenticationclient_lstate_t *ls = lineGetState(line, t);
    if (ls->request != NULL)
    {
        const tunnel_progress_t writer = tunnelWriteUpstream(t, line);
        if (writer == kTunnelFlowStopped)
        {
            tunnelFailLine(t, line);
            return;
        }
        if (writer == kTunnelFlowWaiting || ! authenticationclientWriteRequest(t, line, ls))
            return;
    }
    mutexLock(&ts->control_mutex);
    ts->write_paused = false;
    mutexUnlock(&ts->control_mutex);
    if (tunnelCanSend(t, line, true))
        authenticationclientResumeSync(t);
}

void authenticationclientControlReady(tunnel_t *t, line_t *line)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    // A refused Init seals this edge before the queued Finish arrives.
    if (line != ts->control_line || ! tunnelCanSend(t, line, true))
        return;
    mutexLock(&ts->control_mutex);
    const bool admitted = ! ts->stopping && ! ts->continuity_error;
    ts->write_admitted  = admitted;
    mutexUnlock(&ts->control_mutex);
    if (admitted)
        discard authenticationclientSendAuthenticate(t);
}

static void startControl(void *context)
{
    tunnel_t                      *t    = context;
    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    line_t                        *line = ts->control_line;
    tunnelNextUpstreamInit(t, line);
    // Settle Init before reserving the first request. Est can still be queued.
    if (! tunnelNotifyInit(t, line, true, false))
        tunnelFailLine(t, line);
}

void authenticationclientOpenControlLine(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    // The control line is structurally owned by worker 0; an unregistered or
    // lwIP caller must never reach here (it queues in
    // authenticationclientScheduleReconnect() instead).
    if (UNLIKELY(! currentThreadOwnsWorker(0)))
    {
        LOGF("AuthenticationClient: control line must be opened on worker 0, caller worker: %d",
             workerWIDForLog(getWID()));
        abortProgramNow(1);
        return;
    }

    mutexLock(&ts->control_mutex);
    if (wloopNowMonotonicMS(getWorkerLoop(0)) < authenticationclientRetryNotBeforeLocked(ts))
    {
        mutexUnlock(&ts->control_mutex);
        authenticationclientScheduleReconnect(t);
        return;
    }
    if (UNLIKELY(! ts->started || ts->stopping || ts->continuity_error || ts->control_line != NULL))
    {
        if (ts->verbose)
        {
            LOGD("AuthenticationClient: skipped opening control line stopping=%s existing-line=%s",
                 boolToTrueFalse(ts->stopping),
                 boolToTrueFalse(ts->control_line != NULL));
        }
        mutexUnlock(&ts->control_mutex);
        return;
    }
    authenticationclientClearSessionLocked(ts);
    ts->connected      = false;
    ts->write_admitted = false;
    ts->write_paused   = false;
    ts->pending_count  = 0;
    mutexUnlock(&ts->control_mutex);
    authenticationclientResetFirstUsagePushRuntime(t);

    line_t *line = lineCreateForTunnel(t, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: opening control line on worker %u", (unsigned int) lineGetWID(line));
    }

    mutexLock(&ts->control_mutex);
    ts->control_line = line;
    mutexUnlock(&ts->control_mutex);

    if (! tunnelRunRoot(t, line, startControl, t))
        tunnelFailLine(t, line);
}

void authenticationclientReleaseControlLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    assert(currentThreadOwnsWorker(0));
    authenticationclient_tstate_t *ts      = tunnelGetState(t);
    const bool                     verbose = ts->verbose;

    mutexLock(&ts->control_mutex);
    assert(ts->control_line == l);
    const bool transport_loss = reason == kLineCleanupAbort && ts->started && ! ts->stopping && ! ts->continuity_error;
    ts->control_line   = NULL;
    ts->connected      = false;
    ts->write_admitted = false;
    ts->write_paused   = false;
    ts->pending_count  = 0;
    authenticationclientClearSessionLocked(ts);
    mutexUnlock(&ts->control_mutex);
    if (transport_loss)
        authenticationclientRecordFailure(t, kAuthenticationClientFailureTransportClosed, 0);
    /* Retain unacknowledged relative debt; a saturated A - B cannot rebuild it. */
    ts->catchup_capture_needed = true;
    authenticationclientDiscardStaging(ts);
    authenticationclientLiveClose(ts);
    authenticationclientUpdateRequestTimer(t);
    authenticationclientResetFirstUsagePushRuntime(t);

    if (verbose)
    {
        LOGD("AuthenticationClient: detached control line");
    }

    authenticationclient_lstate_t *ls = lineGetState(l, t);
    if (ls->request != NULL)
        lineReuseBuffer(l, ls->request);
    lineZeroState(ls, sizeof(*ls));
    /* Stop and continuity errors disable retries. A new generation can
     * start only after every resource of the previous one has detached. */
    authenticationclientScheduleReconnect(t);
}

void authenticationclientCloseControlLine(tunnel_t *t, line_t *l)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    assert(ts->control_line == l);
    ts->write_admitted = false;
    mutexUnlock(&ts->control_mutex);
    tunnelCloseFrom(t, l);
}
