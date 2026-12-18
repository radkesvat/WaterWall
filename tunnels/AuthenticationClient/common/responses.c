#include "internal.h"
#include "wendian.h"

#include "loggers/network_logger.h"

static bool authenticationclientErrorEquals(const uint8_t *data, uint32_t length, const char *expected);

static void authenticationclientEscapeError(const uint8_t *data, uint32_t length, char output[528]);

static bool authenticationclientHandleError(tunnel_t *t, line_t *l, uint8_t request_type, const uint8_t *data,
                                            uint32_t length);

void authenticationclientDeferPull(tunnel_t *t, authenticationclient_failure_t failure)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    authenticationclientDiscardStaging(ts);
    authenticationclientRecordFailure(t, failure, kAuthenticationClientRequestTypeGetUsersPage);
    mutexLock(&ts->control_mutex);
    ts->pull_retry_not_before_ms = max(ts->sync_retry_not_before_ms, authenticationclientLocalTimeMS() + 1000);
    ts->sync_retry_not_before_ms = 0;
    ts->pull_requested           = true;
    ts->pull_deferred            = true;
    ts->pull_required            = ! ts->users_loaded;
    mutexUnlock(&ts->control_mutex);
    authenticationclientResumeSync(t);
}

static bool authenticationclientErrorEquals(const uint8_t *data, uint32_t length, const char *expected)
{
    return length == stringLength(expected) && memoryEqual(data, expected, length);
}

static void authenticationclientEscapeError(const uint8_t *data, uint32_t length, char output[528])
{
    static const char hex[] = "0123456789ABCDEF";
    size_t            at    = 0;
    const uint32_t    count = min(length, 128U);
    for (uint32_t i = 0; i < count; ++i)
    {
        const uint8_t byte = data[i];
        if (byte == '\\')
        {
            output[at++] = '\\';
            output[at++] = '\\';
        }
        else if (byte >= 0x20 && byte <= 0x7E)
            output[at++] = (char) byte;
        else
        {
            output[at++] = '\\';
            output[at++] = 'x';
            output[at++] = hex[byte >> 4];
            output[at++] = hex[byte & 15];
        }
    }
    if (length > count)
    {
        static const char marker[] = "...[truncated]";
        memoryCopy(output + at, marker, sizeof(marker) - 1U);
        at += sizeof(marker) - 1U;
    }
    output[at] = '\0';
}

static bool authenticationclientHandleError(tunnel_t *t, line_t *l, uint8_t request_type, const uint8_t *data,
                                            uint32_t length)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (request_type == kAuthenticationClientRequestTypePushUserStats &&
        authenticationclientRejectMissingBatch(t, data, length))
    {
        authenticationclientResumeSync(t);
        return true;
    }
    if (request_type == kAuthenticationRequestTypeLive)
    {
        const bool disabled = authenticationclientErrorEquals(data, length, "live-disabled");
        if (disabled || authenticationclientErrorEquals(data, length, "live-resource-limit") ||
            authenticationclientErrorEquals(data, length, "invalid-live-window") ||
            authenticationclientErrorEquals(data, length, "invalid-live-part"))
        {
            authenticationclientLiveRejected(t, disabled);
            authenticationclientResumeSync(t);
            return true;
        }
    }
    const bool continuity   = authenticationclientErrorEquals(data, length, "accounting-continuity-lost");
    const bool push         = request_type == kAuthenticationClientRequestTypePushUserStats;
    const bool inconsistent = (push || request_type == kAuthenticationClientRequestTypeGetUsersPage) &&
                              (authenticationclientErrorEquals(data, length, "usage-replay-conflict") ||
                               authenticationclientErrorEquals(data, length, "usage-sequence-invalid"));
    const bool credential_rejected = request_type == kAuthenticationClientRequestTypeAuthenticate &&
                                     authenticationclientErrorEquals(data, length, "authentication-failed");
    if (credential_rejected)
    {
        mutexLock(&ts->control_mutex);
        ts->auth_rejected = true;
        mutexUnlock(&ts->control_mutex);
    }
    const bool authentication = authenticationclientErrorEquals(data, length, "authentication-required");
    const bool denied         = push && authenticationclientErrorEquals(data, length, "stats-push-not-allowed");
    if (request_type == kAuthenticationClientRequestTypeGetUsersPage && ! continuity && ! inconsistent &&
        ! authentication)
    {
        authenticationclientDeferPull(t, kAuthenticationClientFailureRemoteError);
        return true;
    }
    authenticationclientRecordFailure(t,
                                      continuity || inconsistent ? kAuthenticationClientFailureContinuity
                                      : credential_rejected      ? kAuthenticationClientFailureCredentialRejected
                                      : denied                   ? kAuthenticationClientFailureStatsPushDenied
                                      : push && ! authentication ? kAuthenticationClientFailureStatsPushRejected
                                                                 : kAuthenticationClientFailureRemoteError,
                                      request_type);
    char diagnostic[528]; /* 128 * 4, truncation marker and terminator. */
    authenticationclientEscapeError(data, length, diagnostic);
    LOGW("AuthenticationClient: request %u failed: %s", request_type, diagnostic);
    if ((continuity || inconsistent) && ! authentication)
    {
        mutexLock(&ts->control_mutex);
        if (ts->distributed || ts->pending_batch != NULL || inconsistent ||
            request_type == kAuthenticationClientRequestTypeGetUsersPage)
            ts->continuity_error = true;
        else if (continuity)
        {
            memoryZero(ts->accounting_epoch, sizeof(ts->accounting_epoch));
            ts->next_batch_sequence = 1;
            ts->last_ack_sequence   = 0;
            memoryZero(ts->last_ack_digest, sizeof(ts->last_ack_digest));
        }
        const bool stopped = ts->continuity_error;
        mutexUnlock(&ts->control_mutex);
        if (stopped)
        {
            authenticationclientRecordFailure(t, kAuthenticationClientFailureContinuity, request_type);
            LOGE("AuthenticationClient: accounting continuity error; retained batch requires reconciliation");
            authenticationclientCloseControlLine(t, l, true);
            return false;
        }
    }
    else if (push && ! authentication)
    {
        mutexLock(&ts->control_mutex);
        ts->stats_push_refused = true;
        ts->stats_retry_not_before_ms =
            wloopNowMonotonicMS(getWorkerLoop(0)) +
            max((uint64_t) kAuthenticationClientStatsRefusalMinRetryMs, (uint64_t) ts->reconnect_interval_ms);
        mutexUnlock(&ts->control_mutex);
    }
    authenticationclientRecoverControlLine(t, l, true);
    return false;
}

/* One request owns an image through validation and its finite policy suffix.
 * Only actual progress on that stream renews its deadline. */
static bool retainStream(tunnel_t *t, uint32_t correlation)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    const bool retained = authenticationclientPendingAppend(
        ts, correlation, kAuthenticationClientRequestTypeGetUsersPage, wloopNowMonotonicMS(getWorkerLoop(0)));
    if (retained)
    {
        ts->stream_correlation = correlation;
        ts->pull_in_flight     = true;
    }
    mutexUnlock(&ts->control_mutex);
    authenticationclientUpdateRequestTimer(t);
    return retained;
}

static void installed(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    if (ts->stream_correlation != 0)
    {
        uint8_t    type;
        const bool removed = authenticationclientPendingRemove(ts, ts->stream_correlation, &type);
        assert(removed && type == kAuthenticationClientRequestTypeGetUsersPage);
        discard removed;
        ts->stream_correlation = 0;
        ts->pull_in_flight     = false;
    }
    ts->installed_pending = true;
    ts->resume_through    = 0;
    ts->pull_required = ts->pull_deferred = false;
    ts->pull_retry_not_before_ms          = 0;
    authenticationclientResetSyncRetryLocked(ts);
    mutexUnlock(&ts->control_mutex);
    authenticationclientUpdateRequestTimer(t);
    authenticationclientScheduleSyncProgress(t);
}

static bool acceptEvent(tunnel_t *t, const uint8_t *data, uint32_t length, uint64_t received_at_ms)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (! ts->authenticated || ! ts->distributed || ! authenticationclientApplyPolicy(t, data, length, received_at_ms))
        return false;
    if (ts->staging.active || ts->policy_revision < ts->resume_through)
        return true;
    if (ts->stream_correlation)
        installed(t);
    else
    {
        mutexLock(&ts->control_mutex);
        ts->installed_pending = true;
        mutexUnlock(&ts->control_mutex);
        authenticationclientScheduleSyncProgress(t);
    }
    return true;
}

static bool sessionShape(const authenticationclient_tstate_t *ts, const uint8_t *data, uint32_t length)
{
    uint8_t decoded[64];
    if (length != (ts->distributed ? kAuthenticationSyncSessionBytes : 128U) ||
        ! asciiHexDecodeBytes(data, 128, decoded, sizeof(decoded)))
        return false;
    return ! ts->distributed ||
           (asciiHexDecodeBytes(data + 128, 32, decoded, 16) && data[176] == kAuthenticationSyncVersion &&
            data[177] <= (unsigned) ts->brotli_enabled && GET_BE64(data + 178) != 0);
}

bool authenticationclientHandleResponseFrame(tunnel_t *t, line_t *l, uint8_t response_type, uint32_t correlation_id,
                                             const uint8_t *data, uint32_t data_len, uint64_t config_revision,
                                             uint64_t stats_revision, uint64_t received_at_ms)
{
    authenticationclient_tstate_t *ts           = tunnelGetState(t);
    if (response_type == kAuthenticationResponseTypePolicy)
    {
        if (correlation_id != 0 || ! acceptEvent(t, data, data_len, received_at_ms))
        {
            authenticationclientRecordFailure(
                t, kAuthenticationClientFailureInvalidResponse, kAuthenticationClientRequestTypeGetUsersPage);
            authenticationclientRecoverControlLine(t, l, true);
            return false;
        }
        return true;
    }
    uint8_t                        request_type = 0;
    mutexLock(&ts->control_mutex);
    const bool found = authenticationclientPendingRemove(ts, correlation_id, &request_type);
    if (found)
    {
        authenticationclientMarkRequestInFlightLocked(ts, request_type, false);
        ts->remote_config_revision = config_revision;
        ts->remote_stats_revision  = stats_revision;
        if (++ts->remote_revision_generation == 0)
            ts->remote_revision_generation = 1;
    }
    const uint64_t generation = ts->remote_revision_generation;
    mutexUnlock(&ts->control_mutex);
    if (! found)
        return true; /* A stale correlation cannot enroll or settle accounting. */
    authenticationclientUpdateRequestTimer(t);
    if (response_type == kAuthenticationClientResponseTypeError)
    {
        return authenticationclientHandleError(t, l, request_type, data, data_len);
    }
    switch (request_type)
    {
    case kAuthenticationClientRequestTypeAuthenticate: {
        if (response_type != kAuthenticationClientResponseTypeSession || ! sessionShape(ts, data, data_len))
        {
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, request_type);
            authenticationclientRecoverControlLine(t, l, true);
            return false;
        }
        mutexLock(&ts->control_mutex);
        if ((ts->accounting_epoch[0] != '\0' && ! memoryEqual(ts->accounting_epoch, data + 64, 64)) ||
            (ts->distributed && ts->lineage[0] && ! memoryEqual(ts->lineage, data + 128, 32)))
        {
            ts->continuity_error = true;
            mutexUnlock(&ts->control_mutex);
            authenticationclientRecordFailure(t, kAuthenticationClientFailureContinuity, request_type);
            authenticationclientCloseControlLine(t, l, true);
            return false;
        }
        if (ts->accounting_epoch[0] == '\0')
        {
            memoryCopy(ts->accounting_epoch, data + 64, 64);
            ts->next_batch_sequence = 1;
            ts->last_ack_sequence   = 0;
            memoryZero(ts->last_ack_digest, sizeof(ts->last_ack_digest));
        }
        if (ts->distributed)
        {
            memoryCopy(ts->lineage, data + 128, 32);
            ts->lineage[32] = 0;
            memoryCopy(ts->server_run, data + 160, 16);
            ts->resume_policy     = ts->users_loaded && memoryEqual(ts->server_run, ts->installed_run, 16);
            ts->brotli_negotiated = data[177] != 0;
        }
        memoryCopy(ts->token, data, 64);
        ts->authenticated           = true;
        ts->auth_rejected           = false;
        ts->catchup_capture_needed  = true;
        ts->pull_requested          = true;
        ts->pull_required           = ts->distributed || ! ts->users_loaded || ! ts->pull_deferred;
        ts->last_auth_success_ms    = authenticationclientLocalTimeMS();
        ts->last_auth_success_valid = true;
        mutexUnlock(&ts->control_mutex);
        if (ts->distributed && ! authenticationclientLedgerSession(ts))
        {
            mutexLock(&ts->control_mutex);
            ts->continuity_error = true;
            mutexUnlock(&ts->control_mutex);
            authenticationclientRecordFailure(t, kAuthenticationClientFailureContinuity, request_type);
            authenticationclientCloseControlLine(t, l, true);
            return false;
        }
        if (ts->distributed &&
            ! authenticationclientLiveSession(t, GET_BE64(data + 178), GET_BE32(data + 186), received_at_ms))
        {
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, request_type);
            authenticationclientRecoverControlLine(t, l, true);
            return false;
        }
        authenticationclientResumeSync(t);
        return true;
    }
    case kAuthenticationClientRequestTypeGetUsersPage: {
        const bool resuming    = ts->resume_policy;
        ts->resume_policy      = false;
        ts->stream_correlation = 0;
        if (resuming && response_type == kAuthenticationResponseTypeResumed && data_len == 8 &&
            GET_BE64(data) >= ts->policy_revision)
        {
            authenticationclientDiscardStaging(ts);
            ts->resume_through = GET_BE64(data);
            if (ts->resume_through == ts->policy_revision)
                installed(t);
            else if (! retainStream(t, correlation_id))
            {
                authenticationclientRecoverControlLine(t, l, true);
                return false;
            }
            return true;
        }
        authenticationclient_failure_t failure = kAuthenticationClientFailureInvalidResponse;
        if (response_type == kAuthenticationClientResponseTypeUsers && ts->pending_batch == NULL)
            failure = authenticationclientAcceptUsersPage(
                t, data, data_len, config_revision, stats_revision, generation, received_at_ms);
        if (failure != kAuthenticationClientFailureNone)
        {
            if (failure == kAuthenticationClientFailureContinuity)
            {
                authenticationclientRecordFailure(t, failure, request_type);
                mutexLock(&ts->control_mutex);
                ts->continuity_error = true;
                mutexUnlock(&ts->control_mutex);
                authenticationclientCloseControlLine(t, l, true);
            }
            else if (ts->distributed)
            {
                authenticationclientRecordFailure(t, failure, request_type);
                authenticationclientRecoverControlLine(t, l, true);
            }
            else
            {
                authenticationclientDeferPull(t, failure);
                return true;
            }
            return false;
        }
        if (ts->distributed)
        {
            if (! ts->staging.active)
                installed(t);
            else if (! retainStream(t, correlation_id))
            {
                authenticationclientRecoverControlLine(t, l, true);
                return false;
            }
            return true;
        }
        break;
    }
    case kAuthenticationRequestTypeLive:
    case kAuthenticationRequestTypeInstalled:
        if (response_type != kAuthenticationResponseTypeOk)
        {
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, request_type);
            authenticationclientRecoverControlLine(t, l, true);
            return false;
        }
        authenticationclientResumeSync(t);
        return true;
    case kAuthenticationClientRequestTypePushUserStats:
        if (response_type != kAuthenticationClientResponseTypeOk ||
            ! authenticationclientAcknowledgeUsageBatch(t, data, data_len))
        {
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, request_type);
            authenticationclientRecoverControlLine(t, l, true);
            return false;
        }
        break;
    case kAuthenticationClientRequestTypePing:
        if (response_type != kAuthenticationClientResponseTypePong)
        {
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, request_type);
            authenticationclientRecoverControlLine(t, l, true);
            return false;
        }
        break;
    default:
        break;
    }
    /* A directly adjacent peer may reply synchronously. Do not let every data
     * page replenish this same response drain without returning to the loop.
     * The last page may validate immediately: validation imports no new rows. */
    if ((ts->staging.active && ! ts->staging.complete) ||
        (! ts->staging.active && (ts->catchup_capture_needed || authenticationclientHasCatchup(ts))))
        authenticationclientScheduleSyncProgress(t);
    else
        authenticationclientResumeSync(t);
    return true;
}
