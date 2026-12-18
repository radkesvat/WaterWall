#include "internal.h"

#include "loggers/network_logger.h"

typedef enum authenticationclient_first_usage_push_result_e
{
    kAuthenticationClientFirstUsagePushQueued = 0,
    kAuthenticationClientFirstUsagePushPending,
    kAuthenticationClientFirstUsagePushNotReady
} authenticationclient_first_usage_push_result_t;

/* Table ownership pins this immutable membership identity. Ordinary refreshes
 * migrate the floor; removal and later recreation establish a new identity. */
static user_t *authenticationclientCurrentUserLocked(authenticationclient_tstate_t *ts, const user_handle_t *handle)
{
    user_t *user = ts->users == NULL ? NULL : usersLookupByIdentifier(ts->users, handle->user_id);
    return user != NULL && handle->generation <= atomicLoadU64(&ts->users_generation) &&
                   handle->generation >= user->runtime.identity_generation_floor
               ? user
               : NULL;
}

static bool authenticationclientHandleCurrentLocked(authenticationclient_tstate_t *ts, const user_handle_t *handle)
{
    return authenticationclientCurrentUserLocked(ts, handle) != NULL;
}

void authenticationclientRegisterPolicyListener(tunnel_t *t, authenticationclient_policy_listener_t *listener)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    assert(listener->owner != NULL && listener->post != NULL);
    listener->next       = ts->policy_listeners;
    ts->policy_listeners = listener;
}

void authenticationclientNotifyPolicy(authenticationclient_tstate_t *ts, uint64_t id)
{
    for (authenticationclient_policy_listener_t *listener = ts->policy_listeners; listener != NULL;
         listener                                         = listener->next)
        listener->post(listener->owner, id);
}

authenticationclient_state_t authenticationclientGetState(tunnel_t *t)
{
    if (UNLIKELY(t == NULL))
        return kAuthenticationClientStateStopped;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    const authenticationclient_state_t state = authenticationclientStateLocked(ts);
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    return state;
}

bool authenticationclientIsReady(tunnel_t *t)
{
    return authenticationclientGetState(t) == kAuthenticationClientStateReady;
}

bool authenticationclientCanAuthenticate(tunnel_t *t)
{
    if (t == NULL)
        return false;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    const bool available = authenticationclientCanAuthenticateLocked(ts);
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    return available;
}

uint64_t authenticationclientUsersGeneration(tunnel_t *t)
{
    if (UNLIKELY(t == NULL))
    {
        return 0;
    }

    authenticationclient_tstate_t *ts = tunnelGetState(t);
    return atomicLoadU64(&ts->users_generation);
}

authenticationclient_uuid_snapshot_result_t authenticationclientGetUUIDSource(
    tunnel_t *t, authenticationclient_uuid_source_t *source_out)
{
    assert(source_out != NULL);
    *source_out = (authenticationclient_uuid_source_t) {0};
    if (t == NULL)
        return kAuthenticationClientUuidSnapshotUnavailable;
    authenticationclient_tstate_t              *ts     = tunnelGetState(t);
    authenticationclient_uuid_snapshot_result_t result = kAuthenticationClientUuidSnapshotUnavailable;
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientCanAuthenticateLocked(ts))
    {
        const size_t count = usersCount(ts->users);
        if (count > ts->sync_max_users || ts->sync_max_users > SIZE_MAX || ts->sync_max_bytes > SIZE_MAX)
            result = kAuthenticationClientUuidSnapshotLimit;
        else
        {
            *source_out =
                (authenticationclient_uuid_source_t) {.users_generation = atomicLoadU64(&ts->users_generation),
                                                      .total_users      = count,
                                                      .max_users        = (size_t) ts->sync_max_users,
                                                      .max_bytes        = (size_t) ts->sync_max_bytes};
            result      = kAuthenticationClientUuidSnapshotOk;
        }
    }
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    return result;
}

authenticationclient_uuid_snapshot_result_t authenticationclientCopyUUIDCandidatePage(
    tunnel_t *t, uint64_t expected_generation, size_t position, size_t max_rows,
    authenticationclient_uuid_candidate_t *entries_out, size_t *count_out, size_t *next_position_out)
{
    assert(expected_generation != 0 && max_rows > 0 && max_rows <= kUsersUuidCandidatePageMax);
    assert(entries_out != NULL && count_out != NULL && next_position_out != NULL);
    *count_out = *next_position_out = 0;
    if (t == NULL)
        return kAuthenticationClientUuidSnapshotUnavailable;
    authenticationclient_tstate_t              *ts     = tunnelGetState(t);
    authenticationclient_uuid_snapshot_result_t result = kAuthenticationClientUuidSnapshotUnavailable;
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientCanAuthenticateLocked(ts))
    {
        if (expected_generation != atomicLoadU64(&ts->users_generation))
            result = kAuthenticationClientUuidSnapshotChanged;
        else if (usersCount(ts->users) > ts->sync_max_users ||
                 ! usersCopyUUIDCandidatePage(ts->users, position, max_rows, entries_out, count_out, next_position_out))
            result = kAuthenticationClientUuidSnapshotLimit;
        else
            result = kAuthenticationClientUuidSnapshotOk;
    }
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    return result;
}

void authenticationclientUserProfileClear(authenticationclient_user_profile_t *profile)
{
    if (profile == NULL)
    {
        return;
    }
    if (profile->name != NULL)
    {
        memoryFree(profile->name);
        profile->name = NULL;
    }
    if (profile->password != NULL)
    {
        memorySecureZero(profile->password, strlen(profile->password) + 1);
        memoryFree(profile->password);
        profile->password = NULL;
    }
}

static void authenticationclientAssertProfileEmpty(authenticationclient_user_profile_t *profile, const char *fn_name)
{
    if (profile == NULL)
    {
        return;
    }

    assert(profile->name == NULL);
    assert(profile->password == NULL);
    if (UNLIKELY(profile->name != NULL || profile->password != NULL))
    {
        LOGF("AuthenticationClient: %s received a non-empty user profile output; clear it before reuse", fn_name);
        abortProgramNow(1);
    }
}

typedef enum authenticationclient_credential_kind_e
{
    kAuthenticationClientCredentialSHA224,
    kAuthenticationClientCredentialSHA256,
    kAuthenticationClientCredentialUUID,
    kAuthenticationClientCredentialWireGuard,
    kAuthenticationClientCredentialPassword
} authenticationclient_credential_kind_t;

/* control_mutex -> users_lock pins availability, generation and table identity;
 * userCopyAccess holds configuration/stats ownership for eligibility and profile. */
static authenticationclient_user_lookup_result_t authenticationclientResolveCredential(
    tunnel_t *t, authenticationclient_credential_kind_t kind, const void *credential, user_handle_t *handle_out,
    authenticationclient_user_profile_t *profile_out, const user_handle_t *expected_identity, const char *fn_name)
{
    authenticationclientAssertProfileEmpty(profile_out, fn_name);
    if (UNLIKELY(t == NULL || credential == NULL || handle_out == NULL ||
                 (expected_identity != NULL && ! userHandleIsValid(expected_identity)) ||
                 (kind == kAuthenticationClientCredentialPassword && ((const char *) credential)[0] == '\0')))
    {
        if (handle_out != NULL)
            userHandleClear(handle_out);
        return kAuthenticationClientUserLookupInvalidArgument;
    }

    sha256_hash_t sha256 = {0};
    if (kind == kAuthenticationClientCredentialPassword &&
        UNLIKELY(wCryptoSHA256(&sha256, credential, stringLength(credential)) != kWCryptoOk))
    {
        memorySecureZero(&sha256, sizeof(sha256));
        userHandleClear(handle_out);
        return kAuthenticationClientUserLookupHashFailed;
    }

    authenticationclient_tstate_t            *ts     = tunnelGetState(t);
    const uint64_t                            now_ms = authenticationclientLocalTimeMS();
    authenticationclient_user_lookup_result_t result = kAuthenticationClientUserLookupUserNotFound;
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    user_t *user = NULL;
    if (! authenticationclientCanAuthenticateLocked(ts))
        result = kAuthenticationClientUserLookupUsersUnavailable;
    else
    {
        switch (kind)
        {
        case kAuthenticationClientCredentialSHA224:
            user = usersLookupBySHA224(ts->users, credential);
            break;
        case kAuthenticationClientCredentialSHA256:
            user = usersLookupBySHA256(ts->users, credential);
            break;
        case kAuthenticationClientCredentialUUID:
            user = usersLookupByUUID(ts->users, credential);
            break;
        case kAuthenticationClientCredentialWireGuard:
            user = usersLookupByWireGuardPublicKey(ts->users, credential);
            break;
        case kAuthenticationClientCredentialPassword:
            user = usersLookupBySHA256(ts->users, sha256.bytes);
            break;
        }
    }
    if (user != NULL && authenticationclientIdDetachedLocked(ts, userGetId(user)))
        user = NULL;
    if (user != NULL && expected_identity != NULL &&
        (expected_identity->generation > atomicLoadU64(&ts->users_generation) ||
         expected_identity->generation < user->runtime.identity_generation_floor ||
         expected_identity->user_id != userGetId(user)))
        user = NULL;
    if (user != NULL)
    {
        if (kind == kAuthenticationClientCredentialPassword && ! userPasswordMatches(user, credential))
            result = kAuthenticationClientUserLookupPasswordMismatch;
        else
        {
            uint64_t                      user_id = 0;
            const user_admission_result_t access  = userCopyAccess(user,
                                                                  now_ms,
                                                                  &user_id,
                                                                  profile_out != NULL ? &profile_out->name : NULL,
                                                                  profile_out != NULL ? &profile_out->password : NULL);
            if (access == kUserAdmissionDisabled)
                result = kAuthenticationClientUserLookupUserDisabled;
            else if (access == kUserAdmissionExpired)
                result = kAuthenticationClientUserLookupUserExpired;
            else if (access == kUserAdmissionTrafficLimited)
                result = kAuthenticationClientUserLookupUserLimitReached;
            else
            {
                assert(access == kUserAdmissionOk);
                if (user_id == 0)
                    result = kAuthenticationClientUserLookupUserIdRequired;
                else
                {
                    userHandleSet(handle_out, atomicLoadU64(&ts->users_generation), user_id);
                    result = kAuthenticationClientUserLookupOk;
                }
            }
        }
    }
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    memorySecureZero(&sha256, sizeof(sha256));
    if (result != kAuthenticationClientUserLookupOk)
        userHandleClear(handle_out);
    return result;
}

bool authenticationclientGetUserBySHA256(tunnel_t *t, const uint8_t sha256[SHA256_DIGEST_SIZE],
                                         user_handle_t *handle_out)
{
    return authenticationclientResolveCredential(t,
                                                 kAuthenticationClientCredentialSHA256,
                                                 sha256,
                                                 handle_out,
                                                 NULL,
                                                 NULL,
                                                 "authenticationclientGetUserBySHA256") ==
           kAuthenticationClientUserLookupOk;
}

bool authenticationclientGetUserBySHA224(tunnel_t *t, const uint8_t sha224[SHA224_DIGEST_SIZE],
                                         user_handle_t *handle_out)
{
    return authenticationclientGetUserBySHA224WithProfile(t, sha224, handle_out, NULL);
}

bool authenticationclientGetUserBySHA224WithProfile(tunnel_t *t, const uint8_t sha224[SHA224_DIGEST_SIZE],
                                                    user_handle_t                       *handle_out,
                                                    authenticationclient_user_profile_t *profile_out)
{
    return authenticationclientResolveCredential(t,
                                                 kAuthenticationClientCredentialSHA224,
                                                 sha224,
                                                 handle_out,
                                                 profile_out,
                                                 NULL,
                                                 "authenticationclientGetUserBySHA224WithProfile") ==
           kAuthenticationClientUserLookupOk;
}

bool authenticationclientGetUserByUUID(tunnel_t *t, const uint8_t uuid[kWwUuidBytesLen], user_handle_t *handle_out)
{
    return authenticationclientGetUserByUUIDWithProfile(t, uuid, handle_out, NULL) == kAuthenticationClientUserLookupOk;
}

authenticationclient_user_lookup_result_t authenticationclientGetUserByUUIDWithProfile(
    tunnel_t *t, const uint8_t uuid[kWwUuidBytesLen], user_handle_t *handle_out,
    authenticationclient_user_profile_t *profile_out)
{
    return authenticationclientResolveCredential(t,
                                                 kAuthenticationClientCredentialUUID,
                                                 uuid,
                                                 handle_out,
                                                 profile_out,
                                                 NULL,
                                                 "authenticationclientGetUserByUUIDWithProfile");
}

authenticationclient_user_lookup_result_t authenticationclientResolveUUIDCandidateWithProfile(
    tunnel_t *t, uint64_t source_generation, const authenticationclient_uuid_candidate_t *candidate,
    user_handle_t *handle_out, authenticationclient_user_profile_t *profile_out)
{
    const user_handle_t expected_identity = {.generation = source_generation,
                                             .user_id    = candidate != NULL ? candidate->user_id : 0};
    return authenticationclientResolveCredential(t,
                                                 kAuthenticationClientCredentialUUID,
                                                 candidate != NULL ? candidate->uuid : NULL,
                                                 handle_out,
                                                 profile_out,
                                                 &expected_identity,
                                                 "authenticationclientResolveUUIDCandidateWithProfile");
}

bool authenticationclientGetUserByWireGuardPublicKey(tunnel_t      *t,
                                                     const uint8_t  publickey[USER_WIREGUARD_PUBLICKEY_SIZE],
                                                     user_handle_t *handle_out)
{
    return authenticationclientGetUserByWireGuardPublicKeyWithProfile(t, publickey, handle_out, NULL) ==
           kAuthenticationClientUserLookupOk;
}

authenticationclient_user_lookup_result_t authenticationclientGetUserByWireGuardPublicKeyWithProfile(
    tunnel_t *t, const uint8_t publickey[USER_WIREGUARD_PUBLICKEY_SIZE], user_handle_t *handle_out,
    authenticationclient_user_profile_t *profile_out)
{
    return authenticationclientResolveCredential(t,
                                                 kAuthenticationClientCredentialWireGuard,
                                                 publickey,
                                                 handle_out,
                                                 profile_out,
                                                 NULL,
                                                 "authenticationclientGetUserByWireGuardPublicKeyWithProfile");
}

bool authenticationclientGetUserByPassword(tunnel_t *t, const char *password, user_handle_t *handle_out)
{
    return authenticationclientGetUserByPasswordWithResult(t, password, handle_out) ==
           kAuthenticationClientUserLookupOk;
}

const char *authenticationclientUserLookupResultString(authenticationclient_user_lookup_result_t result)
{
    switch (result)
    {
    case kAuthenticationClientUserLookupOk:
        return "ok";
    case kAuthenticationClientUserLookupInvalidArgument:
        return "invalid password lookup";
    case kAuthenticationClientUserLookupHashFailed:
        return "password hash failed";
    case kAuthenticationClientUserLookupUsersUnavailable:
        return "users table unavailable";
    case kAuthenticationClientUserLookupUserNotFound:
        return "user not found";
    case kAuthenticationClientUserLookupPasswordMismatch:
        return "password mismatch";
    case kAuthenticationClientUserLookupUserDisabled:
        return "user disabled";
    case kAuthenticationClientUserLookupUserExpired:
        return "user expired";
    case kAuthenticationClientUserLookupUserLimitReached:
        return "user limit reached";
    case kAuthenticationClientUserLookupUserIdRequired:
        return "user id required";
    default:
        return "unknown";
    }
}

authenticationclient_user_lookup_result_t authenticationclientGetUserByPasswordWithResult(tunnel_t      *t,
                                                                                          const char    *password,
                                                                                          user_handle_t *handle_out)
{
    return authenticationclientGetUserByPasswordWithProfile(t, password, handle_out, NULL);
}

authenticationclient_user_lookup_result_t authenticationclientGetUserByPasswordWithProfile(
    tunnel_t *t, const char *password, user_handle_t *handle_out, authenticationclient_user_profile_t *profile_out)
{
    return authenticationclientResolveCredential(t,
                                                 kAuthenticationClientCredentialPassword,
                                                 password,
                                                 handle_out,
                                                 profile_out,
                                                 NULL,
                                                 "authenticationclientGetUserByPasswordWithProfile");
}

bool authenticationclientUserHandleIsLive(tunnel_t *t, const user_handle_t *handle)
{
    if (UNLIKELY(t == NULL || ! userHandleIsValid(handle)))
    {
        return false;
    }

    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    bool                           live   = false;
    uint64_t                       now_ms = authenticationclientLocalTimeMS();

    rwlockReadLock(&ts->users_lock);
    live = authenticationclientHandleCurrentLocked(ts, handle) &&
           ! authenticationclientIdDetachedLocked(ts, handle->user_id) &&
           ! usersRuntimeShouldCloseByIdentifier(ts->users, handle->user_id, now_ms);
    rwlockReadUnlock(&ts->users_lock);

    return live;
}

cJSON *authenticationclientUserToJson(tunnel_t *t, const user_handle_t *handle)
{
    if (UNLIKELY(t == NULL || ! userHandleIsValid(handle)))
    {
        return NULL;
    }

    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    cJSON                         *json = NULL;

    rwlockReadLock(&ts->users_lock);
    if (LIKELY(ts->users != NULL) && handle->generation == atomicLoadU64(&ts->users_generation))
    {
        json = usersUserToJsonByIdentifier(ts->users, handle->user_id);
    }
    rwlockReadUnlock(&ts->users_lock);

    return json;
}

cJSON *authenticationclientUsersToJson(tunnel_t *t)
{
    if (UNLIKELY(t == NULL))
    {
        return NULL;
    }

    authenticationclient_tstate_t *ts   = tunnelGetState(t);
    cJSON                         *json = NULL;

    rwlockReadLock(&ts->users_lock);
    if (LIKELY(ts->users != NULL))
    {
        json = usersToJson(ts->users);
    }
    rwlockReadUnlock(&ts->users_lock);

    return json;
}

bool authenticationclientUserGetStats(tunnel_t *t, const user_handle_t *handle, user_stat_t *stats_out)
{
    if (UNLIKELY(t == NULL || stats_out == NULL || ! userHandleIsValid(handle)))
    {
        return false;
    }

    authenticationclient_tstate_t *ts = tunnelGetState(t);
    bool                           ok = false;

    rwlockReadLock(&ts->users_lock);
    user_t *user = NULL;
    if (LIKELY(ts->users != NULL) && handle->generation == atomicLoadU64(&ts->users_generation))
    {
        user = usersLookupByIdentifier(ts->users, handle->user_id);
    }
    if (user != NULL)
    {
        userGetStats(user, stats_out);
        ok = true;
    }
    rwlockReadUnlock(&ts->users_lock);

    if (UNLIKELY(! ok))
    {
        memoryZero(stats_out, sizeof(*stats_out));
    }
    return ok;
}

/* A refreshed table preserves admission for continuously present accounts. */
static bool authenticationclientCanAdmitHandleLocked(authenticationclient_tstate_t *ts, const user_handle_t *handle)
{
    return authenticationclientCanAuthenticateLocked(ts) && authenticationclientHandleCurrentLocked(ts, handle) &&
           ! authenticationclientIdDetachedLocked(ts, handle->user_id);
}

bool authenticationclientUserCanStartSession(tunnel_t *t, const user_handle_t *handle)
{
    if (t == NULL || ! userHandleIsValid(handle))
        return false;

    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    const bool eligible =
        authenticationclientCanAdmitHandleLocked(ts, handle) &&
        ! usersRuntimeShouldCloseByIdentifier(ts->users, handle->user_id, authenticationclientLocalTimeMS());
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    return eligible;
}

user_admission_result_t authenticationclientUserTryAdmitConnection(tunnel_t *t, const user_handle_t *handle,
                                                                   const user_ip_key_t *ip_key, uint64_t now_ms)
{
    if (UNLIKELY(t == NULL || ! userHandleIsValid(handle)))
    {
        return kUserAdmissionInvalid;
    }

    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    user_admission_result_t        result = kUserAdmissionInvalid;

    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientCanAdmitHandleLocked(ts, handle))
    {
        result = usersTryAdmitConnectionByIdentifier(ts->users, handle->user_id, ip_key, now_ms);
    }
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);

    return result;
}

void authenticationclientUserReleaseConnection(tunnel_t *t, const user_handle_t *handle, const user_ip_key_t *ip_key)
{
    if (UNLIKELY(t == NULL || ! userHandleIsValid(handle)))
    {
        return;
    }

    authenticationclient_tstate_t *ts = tunnelGetState(t);

    rwlockReadLock(&ts->users_lock);
    // Releasing by stable handle key hits the user even after a refresh; live counters are migrated
    // across the refresh so the release lands on the object that counted this connection. A miss
    // (revoked user) is a harmless no-op.
    if (authenticationclientHandleCurrentLocked(ts, handle))
    {
        usersReleaseConnectionByIdentifier(ts->users, handle->user_id, ip_key);
    }
    rwlockReadUnlock(&ts->users_lock);
}

static void authenticationclientResetFirstUsagePushState(tunnel_t *t)
{
    if (UNLIKELY(t == NULL))
    {
        return;
    }

    authenticationclient_tstate_t *ts = tunnelGetState(t);

    mutexLock(&ts->control_mutex);
    ts->first_usage_push_requested = false;
    ts->first_usage_push_deferred  = false;
    mutexUnlock(&ts->control_mutex);

    authenticationclientResetFirstUsagePushRuntime(t);
}

static void authenticationclientFirstUsagePushOnWorker0(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard worker_ptr;
    discard arg2;
    discard arg3;

    tunnel_t *t = arg1;
    if (UNLIKELY(t == NULL))
    {
        return;
    }

    if (UNLIKELY(! authenticationclientSendPushUserStats(t)))
    {
        authenticationclient_tstate_t *ts = tunnelGetState(t);
        mutexLock(&ts->control_mutex);
        const bool deferred = ts->push_in_flight || ts->pull_in_flight || ts->pull_required || ts->stats_push_refused ||
                              ts->write_paused || ts->pending_count >= ts->max_pending_requests ||
                              authenticationclientRetryNotBeforeLocked(ts) > authenticationclientLocalTimeMS();
        if (deferred)
        {
            ts->first_usage_push_deferred = true;
        }
        mutexUnlock(&ts->control_mutex);
        if (! deferred && ! ts->distributed)
        {
            authenticationclientResetFirstUsagePushState(t);
        }
    }
}

static authenticationclient_first_usage_push_result_t authenticationclientRequestFirstUsagePush(tunnel_t *t)
{
    authenticationclient_tstate_t                 *ts     = tunnelGetState(t);
    authenticationclient_first_usage_push_result_t result = kAuthenticationClientFirstUsagePushNotReady;

    mutexLock(&ts->control_mutex);
    ts->push_requested = true;
    if (ts->push_in_flight || ts->pull_in_flight || ts->pull_required || ts->stats_push_refused || ts->write_paused ||
        ts->pending_count >= ts->max_pending_requests ||
        authenticationclientRetryNotBeforeLocked(ts) > authenticationclientLocalTimeMS())
    {
        ts->first_usage_push_requested = true;
        ts->first_usage_push_deferred  = true;
        result                         = kAuthenticationClientFirstUsagePushPending;
    }
    else if (ts->first_usage_push_requested)
    {
        result = kAuthenticationClientFirstUsagePushPending;
    }
    else if (LIKELY(ts->authenticated && ts->write_admitted && ! ts->stopping && ts->control_line != NULL))
    {
        ts->first_usage_push_requested = true;
        result                         = kAuthenticationClientFirstUsagePushQueued;
    }
    mutexUnlock(&ts->control_mutex);

    if (result == kAuthenticationClientFirstUsagePushQueued)
    {
        if (UNLIKELY(sendWorkerMessageForceQueueWithCleanup(
                         0, authenticationclientFirstUsagePushOnWorker0, NULL, t, NULL, NULL) !=
                     kWorkerMessageSubmitAccepted))
        {
            authenticationclientResetFirstUsagePushState(t);
            result = kAuthenticationClientFirstUsagePushNotReady;
        }
    }
    return result;
}

static bool authenticationclientAccountTraffic(tunnel_t *t, const user_handle_t *handle, uint64_t upload_bytes,
                                               uint64_t download_bytes, uint64_t now_ms, bool check_generation,
                                               bool *found_out)
{
    if (found_out != NULL)
        *found_out = false;
    if (UNLIKELY(t == NULL || ! userHandleIsValid(handle)))
    {
        return false;
    }

    authenticationclient_tstate_t *ts                      = tunnelGetState(t);
    bool                           should_close            = false;
    bool                           first_usage_push_needed = false;

    rwlockReadLock(&ts->users_lock);
    if (authenticationclientHandleCurrentLocked(ts, handle) &&
        (! check_generation || handle->generation == atomicLoadU64(&ts->users_generation)))
    {
        // AccountTraffic returns close=true when the user is gone (revoked), so a removed user's
        // traffic is rejected and the connection is torn down.
        should_close = usersAccountTrafficScaledByIdentifier(ts->users,
                                                             handle->user_id,
                                                             upload_bytes,
                                                             download_bytes,
                                                             ts->traffic_multiplier,
                                                             now_ms,
                                                             found_out,
                                                             &first_usage_push_needed);
        if (authenticationclientIdDetachedLocked(ts, handle->user_id))
        {
            should_close            = true;
            first_usage_push_needed = false;
        }
    }
    else if (! check_generation)
        should_close = true;
    rwlockReadUnlock(&ts->users_lock);

    if (first_usage_push_needed)
    {
        authenticationclient_first_usage_push_result_t result = authenticationclientRequestFirstUsagePush(t);
        if (result == kAuthenticationClientFirstUsagePushNotReady)
        {
            rwlockReadLock(&ts->users_lock);
            if (authenticationclientHandleCurrentLocked(ts, handle))
            {
                usersResetFirstUsagePushRequestByIdentifier(ts->users, handle->user_id);
            }
            rwlockReadUnlock(&ts->users_lock);
        }
    }

    return should_close;
}

bool authenticationclientUserAddTraffic(tunnel_t *t, const user_handle_t *handle, uint64_t upload_bytes,
                                        uint64_t download_bytes)
{
    bool    found = false;
    discard authenticationclientAccountTraffic(t, handle, upload_bytes, download_bytes, 0, true, &found);
    return found;
}

bool authenticationclientUserAccountTraffic(tunnel_t *t, const user_handle_t *handle, uint64_t upload_bytes,
                                            uint64_t download_bytes, uint64_t now_ms)
{
    return authenticationclientAccountTraffic(t, handle, upload_bytes, download_bytes, now_ms, false, NULL);
}

bool authenticationclientUserShouldClose(tunnel_t *t, const user_handle_t *handle, uint64_t now_ms)
{
    if (UNLIKELY(t == NULL || ! userHandleIsValid(handle)))
    {
        return false;
    }

    authenticationclient_tstate_t *ts           = tunnelGetState(t);
    bool                           should_close = false;

    rwlockReadLock(&ts->users_lock);
    if (LIKELY(ts->users != NULL))
    {
        // Returns true when the user is disabled, expired, over quota, or removed from the table.
        should_close = ! authenticationclientHandleCurrentLocked(ts, handle) ||
                       authenticationclientIdDetachedLocked(ts, handle->user_id) ||
                       usersRuntimeShouldCloseByIdentifier(ts->users, handle->user_id, now_ms);
    }
    rwlockReadUnlock(&ts->users_lock);

    return should_close;
}

static void authenticationclientRequestPullOnWorker0(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard worker_ptr;
    discard arg2;
    discard arg3;

    discard authenticationclientSendGetAllUsers(arg1);
}

static void authenticationclientRequestPushOnWorker0(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard worker_ptr;
    discard arg2;
    discard arg3;

    discard authenticationclientSendPushUserStats(arg1);
}

void authenticationclientRequestPull(tunnel_t *t)
{
    if (UNLIKELY(t == NULL))
    {
        return;
    }

    if (currentThreadOwnsWorker(0))
    {
        discard authenticationclientSendGetAllUsers(t);
        return;
    }

    /* An external pull request is an explicit best-effort observation; the
     * periodic synchronization timer remains the required progress owner. */
    sendWorkerMessageForceQueueBestEffort(0, authenticationclientRequestPullOnWorker0, t, NULL, NULL);
}

void authenticationclientRequestPush(tunnel_t *t)
{
    if (UNLIKELY(t == NULL))
    {
        return;
    }

    if (currentThreadOwnsWorker(0))
    {
        discard authenticationclientSendPushUserStats(t);
        return;
    }

    /* See authenticationclientRequestPull(): this ad-hoc request owns no
     * latched progress state and may be superseded by the periodic push. */
    sendWorkerMessageForceQueueBestEffort(0, authenticationclientRequestPushOnWorker0, t, NULL, NULL);
}

bool authenticationclientUserObservePayload(tunnel_t *t, const user_handle_t *handle, uint64_t upload_bytes,
                                            uint64_t download_bytes, uint64_t now_ms)
{
    assert(t != NULL && userHandleIsValid(handle));
    authenticationclient_tstate_t *ts                      = tunnelGetState(t);
    bool                           first_usage_push_needed = false;
    rwlockReadLock(&ts->users_lock);
    bool close = ! authenticationclientHandleCurrentLocked(ts, handle) ||
                 authenticationclientIdDetachedLocked(ts, handle->user_id) ||
                 usersObserveTrafficByIdentifier(
                     ts->users, handle->user_id, upload_bytes, download_bytes, now_ms, &first_usage_push_needed);
    rwlockReadUnlock(&ts->users_lock);
    if (first_usage_push_needed &&
        authenticationclientRequestFirstUsagePush(t) == kAuthenticationClientFirstUsagePushNotReady)
    {
        rwlockReadLock(&ts->users_lock);
        if (authenticationclientHandleCurrentLocked(ts, handle))
            usersResetFirstUsagePushRequestByIdentifier(ts->users, handle->user_id);
        rwlockReadUnlock(&ts->users_lock);
    }
    return close;
}

static authenticationclient_bandwidth_ticket_t *authenticationclientBandwidthTicket(authenticationclient_tstate_t *ts,
                                                                                    uint64_t user_id, uint64_t ticket)
{
    if (ticket == 0 || ts->bandwidth_tickets == NULL)
        return NULL;
    authenticationclient_bandwidth_ticket_t *record =
        &ts->bandwidth_tickets[ticket % kAuthenticationClientBandwidthMaxTickets];
    return record->id == ticket && record->user_id == user_id ? record : NULL;
}

uint64_t authenticationclientUserBandwidthRegister(tunnel_t *t, const user_handle_t *handle,
                                                   user_bandwidth_direction_t direction)
{
    assert(t != NULL && userHandleIsValid(handle) && direction <= kUserBandwidthDownload);
    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    uint64_t                       ticket = 0;
    mutexLock(&ts->control_mutex);
    if (ts->bandwidth_ticket_count >= kAuthenticationClientBandwidthMaxTickets ||
        ts->bandwidth_last_ticket == UINT64_MAX)
        goto done;
    if (ts->bandwidth_tickets == NULL)
        ts->bandwidth_tickets =
            memoryAllocateZero(kAuthenticationClientBandwidthMaxTickets * sizeof(*ts->bandwidth_tickets));
    for (size_t i = 0; i < kAuthenticationClientBandwidthMaxTickets && ts->bandwidth_last_ticket != UINT64_MAX; ++i)
    {
        uint64_t                                 candidate = ++ts->bandwidth_last_ticket;
        authenticationclient_bandwidth_ticket_t *record =
            &ts->bandwidth_tickets[candidate % kAuthenticationClientBandwidthMaxTickets];
        if (record->id != 0)
            continue;
        rwlockReadLock(&ts->users_lock);
        bool registered = authenticationclientHandleCurrentLocked(ts, handle) &&
                          ! authenticationclientIdDetachedLocked(ts, handle->user_id) &&
                          usersBandwidthRegisterByIdentifier(ts->users, handle->user_id, direction, candidate);
        rwlockReadUnlock(&ts->users_lock);
        if (registered)
        {
            *record = (authenticationclient_bandwidth_ticket_t) {
                .id = candidate, .user_id = handle->user_id, .direction = direction};
            ++ts->bandwidth_ticket_count;
            ticket = candidate;
        }
        break;
    }
done:
    mutexUnlock(&ts->control_mutex);
    return ticket;
}

void authenticationclientUserBandwidthSetEligible(tunnel_t *t, const user_handle_t *handle,
                                                  user_bandwidth_direction_t direction, uint64_t ticket, bool eligible)
{
    assert(t != NULL && userHandleIsValid(handle) && ticket != 0);
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientHandleCurrentLocked(ts, handle))
        usersBandwidthSetEligibleByIdentifier(ts->users, handle->user_id, direction, ticket, eligible);
    rwlockReadUnlock(&ts->users_lock);
}

static void authenticationclientBandwidthCostSubtract(buffer_budget_cost_t *used, buffer_budget_cost_t cost)
{
    assert(used->bytes >= cost.bytes && used->charge >= cost.charge);
    used->bytes -= cost.bytes;
    used->charge -= cost.charge;
}

void authenticationclientUserBandwidthCancel(tunnel_t *t, const user_handle_t *handle,
                                             user_bandwidth_direction_t direction, uint64_t ticket)
{
    assert(t != NULL && userHandleIsValid(handle));
    if (ticket == 0)
        return;
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    authenticationclient_bandwidth_ticket_t *record = authenticationclientBandwidthTicket(ts, handle->user_id, ticket);
    if (record != NULL)
    {
        assert(record->direction == direction);
        rwlockReadLock(&ts->users_lock);
        if (authenticationclientHandleCurrentLocked(ts, handle))
            usersBandwidthCancelByIdentifier(ts->users, handle->user_id, direction, ticket);
        rwlockReadUnlock(&ts->users_lock);
        authenticationclientBandwidthCostSubtract(&ts->bandwidth_queued_cost, record->cost);
        memoryZero(record, sizeof(*record));
        --ts->bandwidth_ticket_count;
    }
    mutexUnlock(&ts->control_mutex);
}

bool authenticationclientUserBandwidthReserve(tunnel_t *t, const user_handle_t *handle, uint64_t ticket,
                                              buffer_budget_cost_t cost)
{
    assert(t != NULL && userHandleIsValid(handle) && ticket != 0);
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    bool                           ok = false;
    mutexLock(&ts->control_mutex);
    authenticationclient_bandwidth_ticket_t *record = authenticationclientBandwidthTicket(ts, handle->user_id, ticket);
    buffer_budget_cost_t                    *used   = &ts->bandwidth_queued_cost;
    if (record == NULL || cost.bytes > (64U << 20) - used->bytes || cost.charge > (128U << 20) - used->charge)
        goto done;
    rwlockReadLock(&ts->users_lock);
    ok = authenticationclientHandleCurrentLocked(ts, handle) &&
         ! authenticationclientIdDetachedLocked(ts, handle->user_id) &&
         usersBandwidthReserveByIdentifier(ts->users, handle->user_id, record->direction, ticket, cost);
    rwlockReadUnlock(&ts->users_lock);
    if (ok)
    {
        used->bytes += cost.bytes;
        used->charge += cost.charge;
        record->cost.bytes += cost.bytes;
        record->cost.charge += cost.charge;
    }
done:
    mutexUnlock(&ts->control_mutex);
    return ok;
}

void authenticationclientUserBandwidthRelease(tunnel_t *t, const user_handle_t *handle, uint64_t ticket,
                                              buffer_budget_cost_t cost)
{
    assert(t != NULL && userHandleIsValid(handle) && ticket != 0);
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    mutexLock(&ts->control_mutex);
    authenticationclient_bandwidth_ticket_t *record = authenticationclientBandwidthTicket(ts, handle->user_id, ticket);
    if (record != NULL)
    {
        rwlockReadLock(&ts->users_lock);
        if (authenticationclientHandleCurrentLocked(ts, handle))
            usersBandwidthReleaseByIdentifier(ts->users, handle->user_id, record->direction, ticket, cost);
        rwlockReadUnlock(&ts->users_lock);
        authenticationclientBandwidthCostSubtract(&record->cost, cost);
        authenticationclientBandwidthCostSubtract(&ts->bandwidth_queued_cost, cost);
    }
    mutexUnlock(&ts->control_mutex);
}

user_bandwidth_result_t authenticationclientUserBandwidthPreview(tunnel_t *t, const user_handle_t *handle,
                                                                 user_bandwidth_direction_t direction, uint64_t ticket,
                                                                 uint64_t bytes, bool datagram)
{
    assert(t != NULL && userHandleIsValid(handle));
    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    user_bandwidth_result_t        result = {.decision = kUserDeliveryReject};
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientHandleCurrentLocked(ts, handle) &&
        ! authenticationclientIdDetachedLocked(ts, handle->user_id))
        result = usersBandwidthPreviewByIdentifier(ts->users, handle->user_id, direction, ticket, bytes, datagram);
    rwlockReadUnlock(&ts->users_lock);
    return result;
}

user_delivery_decision_t authenticationclientUserReserveDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                 user_bandwidth_direction_t direction, uint64_t ticket,
                                                                 uint64_t bytes, bool datagram, bool more,
                                                                 user_delivery_grant_t *grant)
{
    assert(t != NULL && userHandleIsValid(handle));
    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    user_delivery_decision_t       result = kUserDeliveryReject;
    rwlockReadLock(&ts->users_lock);
    user_t *user = authenticationclientCurrentUserLocked(ts, handle);
    if (user != NULL && ! authenticationclientIdDetachedLocked(ts, handle->user_id))
        result = userReserveDelivery(user, direction, ticket, bytes, datagram, more, grant);
    rwlockReadUnlock(&ts->users_lock);
    return result;
}

user_delivery_decision_t authenticationclientUserSettleDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                const user_delivery_grant_t *grant, bool deliver)
{
    assert(t != NULL && userHandleIsValid(handle));
    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    user_delivery_decision_t       result = kUserDeliveryReject;
    rwlockReadLock(&ts->users_lock);
    user_t *user = authenticationclientCurrentUserLocked(ts, handle);
    if (user != NULL)
        result = userSettleDelivery(user,
                                    grant,
                                    deliver && ! authenticationclientIdDetachedLocked(ts, handle->user_id),
                                    ts->traffic_multiplier);
    rwlockReadUnlock(&ts->users_lock);
    return result;
}

user_delivery_decision_t authenticationclientUserCommitDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                user_bandwidth_direction_t direction, uint64_t ticket,
                                                                uint64_t bytes, bool datagram, bool more)
{
    assert(t != NULL && userHandleIsValid(handle));
    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    user_delivery_decision_t       result = kUserDeliveryReject;
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientHandleCurrentLocked(ts, handle) &&
        ! authenticationclientIdDetachedLocked(ts, handle->user_id))
        result = usersCommitDeliveryByIdentifier(
            ts->users, handle->user_id, direction, ticket, bytes, datagram, more, ts->traffic_multiplier);
    rwlockReadUnlock(&ts->users_lock);
    return result;
}

user_delivery_decision_t authenticationclientUserCommitFinalDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                     user_bandwidth_direction_t direction,
                                                                     uint64_t                   bytes)
{
    assert(t != NULL && userHandleIsValid(handle));
    authenticationclient_tstate_t *ts     = tunnelGetState(t);
    user_delivery_decision_t       result = kUserDeliveryReject;
    rwlockReadLock(&ts->users_lock);
    if (authenticationclientHandleCurrentLocked(ts, handle) &&
        ! authenticationclientIdDetachedLocked(ts, handle->user_id))
        result =
            usersCommitFinalDeliveryByIdentifier(ts->users, handle->user_id, direction, bytes, ts->traffic_multiplier);
    rwlockReadUnlock(&ts->users_lock);
    return result;
}

void authenticationclientWireGuardAuthorizationClear(authenticationclient_wireguard_authorization_t *authorization)
{
    authenticationclientUserProfileClear(&authorization->profile);
    memoryZero(authorization, sizeof(*authorization));
}

authenticationclient_user_lookup_result_t authenticationclientCopyWireGuardAuthorization(
    tunnel_t *t, const uint8_t public_key[USER_WIREGUARD_PUBLICKEY_SIZE],
    authenticationclient_wireguard_authorization_t *authorization)
{
    assert(public_key != NULL && authorization != NULL);
    authenticationclientAssertProfileEmpty(&authorization->profile, "authenticationclientCopyWireGuardAuthorization");
    *authorization = (authenticationclient_wireguard_authorization_t) {0};
    if (t == NULL)
        return kAuthenticationClientUserLookupUsersUnavailable;
    authenticationclient_tstate_t            *ts     = tunnelGetState(t);
    authenticationclient_user_lookup_result_t result = kAuthenticationClientUserLookupUserNotFound;
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    if (! authenticationclientCanAuthenticateLocked(ts))
        result = kAuthenticationClientUserLookupUsersUnavailable;
    else
    {
        user_t *user = usersLookupByWireGuardPublicKey(ts->users, public_key);
        if (user != NULL && ! authenticationclientIdDetachedLocked(ts, userGetId(user)))
        {
            uint64_t                      id     = 0;
            const user_admission_result_t access = userCopyAccess(user,
                                                                  authenticationclientLocalTimeMS(),
                                                                  &id,
                                                                  &authorization->profile.name,
                                                                  &authorization->profile.password);
            if (access == kUserAdmissionDisabled)
                result = kAuthenticationClientUserLookupUserDisabled;
            else if (access == kUserAdmissionExpired)
                result = kAuthenticationClientUserLookupUserExpired;
            else if (access == kUserAdmissionTrafficLimited)
                result = kAuthenticationClientUserLookupUserLimitReached;
            else if (id == 0)
                result = kAuthenticationClientUserLookupUserIdRequired;
            else
            {
                rwlockReadLock(&user->lock);
                if (user->wireguard_allowed_ips_valid)
                {
                    authorization->network    = user->wireguard_allowed_ip;
                    authorization->mask       = user->wireguard_allowed_mask;
                    authorization->generation = atomicLoadU64(&ts->users_generation);
                    authorization->continuity = user->runtime.wireguard_generation_floor;
                    userHandleSet(&authorization->handle, authorization->generation, id);
                    result = kAuthenticationClientUserLookupOk;
                }
                rwlockReadUnlock(&user->lock);
            }
        }
    }
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    if (result != kAuthenticationClientUserLookupOk)
        authenticationclientWireGuardAuthorizationClear(authorization);
    return result;
}

bool authenticationclientWireGuardAuthorizationMatches(tunnel_t            *t,
                                                       const uint8_t        public_key[USER_WIREGUARD_PUBLICKEY_SIZE],
                                                       const user_handle_t *handle, uint64_t continuity,
                                                       const ip_addr_t *network, const ip_addr_t *mask)
{
    assert(public_key != NULL && handle != NULL && network != NULL && mask != NULL);
    if (t == NULL || ! userHandleIsValid(handle))
        return false;
    authenticationclient_tstate_t *ts      = tunnelGetState(t);
    bool                           matches = false;
    mutexLock(&ts->control_mutex);
    rwlockReadLock(&ts->users_lock);
    /* Existing bindings retain cached enforcement during explicit control
     * rejection. Shutdown, terminal continuity and an unusable cache still
     * close this gate; this operation never authorizes a new connection. */
    if (ts->started && ! ts->stopping && ! ts->continuity_error && ts->users_loaded && ts->clock_loaded &&
        ts->users != NULL)
    {
        user_t *user = usersLookupByWireGuardPublicKey(ts->users, public_key);
        if (user != NULL && ! authenticationclientIdDetachedLocked(ts, handle->user_id) &&
            ! userRuntimeShouldClose(user, authenticationclientLocalTimeMS()))
        {
            rwlockReadLock(&user->lock);
            matches = user->enabled && user->id == handle->user_id &&
                      handle->generation <= atomicLoadU64(&ts->users_generation) &&
                      handle->generation >= user->runtime.identity_generation_floor &&
                      continuity == user->runtime.wireguard_generation_floor && user->wireguard_allowed_ips_valid &&
                      ipAddrCmp(network, &user->wireguard_allowed_ip) && ipAddrCmp(mask, &user->wireguard_allowed_mask);
            rwlockReadUnlock(&user->lock);
        }
    }
    rwlockReadUnlock(&ts->users_lock);
    mutexUnlock(&ts->control_mutex);
    return matches;
}
