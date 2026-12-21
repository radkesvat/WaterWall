#include "internal.h"

#include "loggers/network_logger.h"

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

static void settleControlWrites(void *userdata)
{
    tunnel_t                      *t  = userdata;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    const bool starting = ! ts->write_admitted;
    const bool admitted = ts->control_line != NULL && ! ts->stopping && ! ts->continuity_error;
    ts->write_admitted  = admitted;
    const bool writable = admitted && ! ts->write_paused;
    mutexUnlock(&ts->control_mutex);

    if (! writable)
        return;
    if (starting)
        discard authenticationclientSendAuthenticate(t);
    else
        authenticationclientResumeSync(t);
}

void authenticationclientAwaitControlWrites(tunnel_t *t, line_t *line)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    /* One decision belongs to the published generation. A Pause, Resume
     * or rejection from Init can still be behind a yielded suffix. */
    const bool admitted = tunnelAfterFeedback(line, &ts->control_writes, settleControlWrites, t);
    discard    admitted; // Stop owns a control line still starting at quiescence.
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
    authenticationclient_lstate_t *ls = lineGetState(line, t);
    authenticationclientLinestateInitialize(ls, lineGetBufferPool(line));

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: opening control line on worker %u", (unsigned int) lineGetWID(line));
    }

    mutexLock(&ts->control_mutex);
    ts->control_line = line;
    mutexUnlock(&ts->control_mutex);

    if (lineCallWithRef(line, tunnelNextUpstreamInit, t) && ts->control_line == line)
        authenticationclientAwaitControlWrites(t, line);
}

static void authenticationclientReleaseControlLine(tunnel_t *t, line_t *l)
{
    assert(currentThreadOwnsWorker(0));
    authenticationclient_tstate_t *ts      = tunnelGetState(t);
    const bool                     verbose = ts->verbose;
    tunnelCancelFeedback(&ts->control_writes);

    mutexLock(&ts->control_mutex);
    assert(ts->control_line == l);
    ts->control_line   = NULL;
    ts->connected      = false;
    ts->write_admitted = false;
    ts->write_paused   = false;
    ts->pending_count  = 0;
    authenticationclientClearSessionLocked(ts);
    mutexUnlock(&ts->control_mutex);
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
    authenticationclientLinestateDestroy(ls);
}

static void authenticationclientReleaseForReconnect(tunnel_t *t, line_t *l)
{
    authenticationclientReleaseControlLine(t, l);
    /* Reconnect only after detaching this generation. A cross-line close
     * can still be waiting behind its earlier submissions. */
    authenticationclientScheduleReconnect(t);
}

void authenticationclientCloseControlLine(tunnel_t *t, line_t *l, bool local)
{
    if (local)
        tunnelCloseFrom(t, l, authenticationclientReleaseControlLine);
    else
        authenticationclientReleaseControlLine(t, l);
}

void authenticationclientRecoverControlLine(tunnel_t *t, line_t *l, bool local)
{
    if (local)
        tunnelCloseFrom(t, l, authenticationclientReleaseForReconnect);
    else
        authenticationclientReleaseForReconnect(t, l);
}
