#include "internal.h"

#include "loggers/network_logger.h"
#include "objects/users_sync.h"

void authenticationclientDestroyUsers(users_t *users)
{
    if (users != NULL)
    {
        usersDestroy(users);
        memoryFreeAligned(users);
    }
}

static users_t *createUsers(void)
{
    users_t *users = memoryAllocateAligned(sizeof(*users), 32);
    if (! usersCreate(users))
    {
        memoryFreeAligned(users);
        return NULL;
    }
    return users;
}

void authenticationclientDiscardStaging(authenticationclient_tstate_t *ts)
{
    authenticationclientDestroyUsers(ts->staging.users);
    memoryFree(ts->staging.rows.clocks);
    ts->staging = (authenticationclient_staging_t) {0};
}

/* Full diagnostic validation remains available separately. These tables were
 * built by the trusted importer; copying preserves its credential values. */
static users_t *createBaseline(const users_t *src)
{
    users_t *copy = createUsers();
    if (copy != NULL && ! usersCopy(copy, src))
    {
        authenticationclientDestroyUsers(copy);
        return NULL;
    }
    return copy;
}

static bool decimal(const cJSON *json, uint64_t *out)
{
    if (! cJSON_IsString(json) || json->valuestring == NULL)
        return false;
    const char *text = json->valuestring;
    if (*text == '\0' || (text[0] == '0' && text[1] != '\0'))
        return false;
    uint64_t value = 0;
    for (; *text != '\0'; ++text)
    {
        if (*text < '0' || *text > '9' || value > (UINT64_MAX - (uint64_t) (*text - '0')) / 10)
            return false;
        value = value * 10 + (uint64_t) (*text - '0');
    }
    *out = value;
    return true;
}

static bool hexText(const cJSON *json, size_t length)
{
    if (! cJSON_IsString(json) || json->valuestring == NULL || strlen(json->valuestring) != length)
        return false;
    for (size_t i = 0; i < length; ++i)
        if (! ((json->valuestring[i] >= '0' && json->valuestring[i] <= '9') ||
               (json->valuestring[i] >= 'a' && json->valuestring[i] <= 'f')))
            return false;
    return true;
}

static uint64_t hex64(const char *text)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 16; ++i)
        value = (value << 4) | (uint64_t) (text[i] <= '9' ? text[i] - '0' : text[i] - 'a' + 10);
    return value;
}

/* The strict parser has checked syntax. Pages contain user objects at
 * depth two, a policy replacement at depth one. Count exact received spans,
 * including internal whitespace, independently of object key order. */
static bool recordBytes(const uint8_t *data, size_t length, size_t row_depth, uint64_t expected, uint64_t *lengths,
                        uint64_t *bytes)
{
    size_t   depth = 0, start = 0;
    uint64_t count = 0, total = 0;
    for (size_t i = 0; i < length; ++i)
    {
        const uint8_t c = data[i];
        if (c == '"')
        {
            for (++i; i < length && data[i] != '"'; ++i)
                if (data[i] == '\\')
                    ++i;
        }
        else if (c == '{' || c == '[')
        {
            if (c == '{' && depth == row_depth)
                start = i;
            ++depth;
        }
        else if (c == '}' || c == ']')
        {
            if (c == '}' && depth == row_depth + 1)
            {
                if (count == expected)
                    return false;
                lengths[count++] = i - start + 1;
                total += i - start + 1;
            }
            --depth;
        }
    }
    *bytes = total;
    return count == expected;
}

static bool reserveRows(authenticationclient_rows_t *rows, size_t additional)
{
    if (additional > SIZE_MAX - rows->count)
        return false;
    const size_t count = rows->count + additional;
    if (count <= rows->capacity)
        return true;
    size_t capacity = rows->capacity == 0 ? 8 : rows->capacity;
    while (capacity < count)
    {
        if (capacity > SIZE_MAX / 2)
            return false;
        capacity *= 2;
    }
    size_t bytes;
    if (! memoryTryComputeArraySize(capacity, sizeof(*rows->clocks), &bytes))
        return false;
    rows->clocks   = memoryReAllocate(rows->clocks, bytes);
    rows->capacity = capacity;
    return true;
}

static uint64_t nextUsersGeneration(authenticationclient_tstate_t *ts)
{
    const uint64_t current = atomicLoadU64(&ts->users_generation);
    if (current == UINT64_MAX)
    {
        LOGF("AuthenticationClient: installed account generation exhausted");
        abortProgramNow(1);
    }
    return current + 1;
}

static bool policyRunMatches(const authenticationclient_tstate_t *ts)
{
    return memoryEqual(ts->installed_run, ts->server_run, sizeof(ts->installed_run));
}

bool authenticationclientSendUsersPage(tunnel_t *t)
{
    authenticationclient_tstate_t  *ts    = tunnelGetState(t);
    authenticationclient_staging_t *stage = &ts->staging;
    if (! stage->active)
    {
        stage->users = createUsers();
        if (stage->users == NULL)
            return false;
        stage->active = true;
        mutexLock(&ts->control_mutex);
        ts->pull_required = true;
        mutexUnlock(&ts->control_mutex);
    }
    char digest[65] = {0};
    asciiHexEncodeBytesLower(ts->last_ack_digest, sizeof(ts->last_ack_digest), (uint8_t *) digest);
    cJSON  *request = cJSON_CreateObject();
    discard cJSON_AddStringToObject(request, "epoch", ts->accounting_epoch);
    char    sequence[24];
    snprintf(sequence, sizeof(sequence), "%" PRIu64, ts->last_ack_sequence);
    discard cJSON_AddStringToObject(request, "sequence", sequence);
    discard cJSON_AddStringToObject(request, "digest", digest);
    if (ts->resume_policy)
    {
        char revision[24];
        snprintf(revision, sizeof(revision), "%" PRIu64, ts->policy_revision);
        discard cJSON_AddStringToObject(request, "after", revision);
    }
    if (stage->cursor[0] != '\0')
    {
        discard cJSON_AddStringToObject(request, "cursor", stage->cursor);
        char    total[24];
        snprintf(total, sizeof(total), "%" PRIu64, stage->total);
        discard cJSON_AddStringToObject(request, "total", total);
        if (stage->complete)
            discard cJSON_AddBoolToObject(request, "validate", true);
    }
    char *text = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);
    const bool sent = authenticationclientSendRequest(
        t, kAuthenticationClientRequestTypeGetUsersPage, (const uint8_t *) text, (uint32_t) strlen(text));
    cJSON_free(text);
    return sent;
}

static authenticationclient_failure_t installStaging(tunnel_t *t, uint64_t generation)
{
    authenticationclient_tstate_t  *ts    = tunnelGetState(t);
    authenticationclient_staging_t *stage = &ts->staging;
    if ((ts->distributed && stage->commit < ts->policy_commit) || usersCount(stage->users) != stage->rows.count ||
        ! usersValidateStructure(stage->users))
        return kAuthenticationClientFailureInvalidResponse;
    users_t *baseline = createBaseline(stage->users);
    if (baseline == NULL)
        return kAuthenticationClientFailureInvalidResponse;
    rwlockWriteLock(&ts->users_lock);
    authenticationclient_accounting_entry_t *debt       = NULL;
    size_t                                   debt_count = 0;
    bool                                     ready;
    if (ts->distributed)
        ready = authenticationclientTrackInitialize(ts) && authenticationclientLedgerPrepareLocked(ts, stage->users);
    else
        ready = authenticationclientPrepareTableDebt(ts, stage->users, &debt, &debt_count);
    if (! ready)
    {
        rwlockWriteUnlock(&ts->users_lock);
        authenticationclientDestroyUsers(baseline);
        return kAuthenticationClientFailureSyncLimit;
    }
    const uint64_t next_generation = nextUsersGeneration(ts);
    const bool     warm            = ts->users_loaded;
    users_t       *old = ts->users, *old_baseline = ts->sync_baseline_users;
    for (size_t i = 0; i < stage->rows.count; ++i)
    {
        user_t *user                             = usersGetAt(stage->users, i);
        user->runtime.identity_generation_floor  = next_generation;
        user->runtime.wireguard_generation_floor = next_generation;
    }
    /* All fallible work is complete. Migration cannot refuse initialized tables. */
    if (! usersMigrateRuntimeStateByIdentifier(stage->users, old))
    {
        LOGF("AuthenticationClient: invalid runtime migration state");
        abortProgramNow(1);
    }
    for (size_t i = 0; i < debt_count; ++i)
    {
        const authenticationclient_accounting_entry_t *entry = &debt[i];
        user_t                                        *user  = usersLookupByIdentifier(stage->users, entry->id);
        if (user != NULL)
            userRestoreClientObservation(user,
                                         entry->first_usage_at_ms,
                                         entry->first_local_at_ms,
                                         entry->first_usage_age_ms,
                                         entry->age_sample_ms,
                                         entry->age_valid);
    }
    /* Migration replaces clocks. A replacement from the policy suffix has
     * its own clock and commit, independent of the original page. */
    for (size_t i = 0; i < stage->rows.count; ++i)
    {
        const authenticationclient_page_clock_t *clock = &stage->rows.clocks[i];
        user_t                                  *user  = usersGetAt(stage->users, i);
        if (ts->distributed)
            authenticationclientLedgerRebaseLocked(
                ts, user, ts->last_ack_sequence, clock->commit, clock->accounting_time_ms, clock->received_at_ms);
        userInstallClientClock(user, clock->server_time_ms, clock->accounting_time_ms, clock->received_at_ms);
    }
    usersResetFirstUsagePushRequests(stage->users);
    if (! ts->distributed)
        authenticationclientInstallDebt(ts, debt, debt_count);
    ts->users                    = stage->users;
    stage->users                 = NULL;
    ts->sync_baseline_users      = baseline;
    const size_t installed_count = stage->rows.count;
    if (ts->distributed)
    {
        authenticationclientTrackTableLocked(ts);
        memoryFree(ts->rows.clocks);
        ts->rows            = stage->rows;
        stage->rows         = (authenticationclient_rows_t) {0};
        ts->encoded_bytes   = stage->encoded_bytes;
        ts->policy_revision = stage->policy_revision;
        ts->policy_commit   = stage->commit;
        memoryCopy(ts->installed_run, ts->server_run, sizeof(ts->installed_run));
    }
    atomicStoreU64(&ts->users_generation, next_generation);
    ts->local_config_revision     = stage->config_revision;
    ts->local_stats_revision      = stage->stats_revision; /* Immutable snapshot revision. */
    ts->local_revision_generation = generation;
    ts->users_loaded = ts->clock_loaded = true;
    rwlockWriteUnlock(&ts->users_lock);
    authenticationclientDiscardStaging(ts);
    mutexLock(&ts->control_mutex);
    ts->pull_required              = false;
    ts->pull_deferred              = false;
    ts->pull_retry_not_before_ms   = 0;
    ts->first_usage_push_requested = false;
    ts->first_usage_push_deferred  = false;
    ts->last_pull_success_ms       = authenticationclientLocalTimeMS();
    ts->last_pull_success_valid    = true;
    authenticationclientResetSyncRetryLocked(ts);
    mutexUnlock(&ts->control_mutex);
    authenticationclientDestroyUsers(old);
    authenticationclientDestroyUsers(old_baseline);
    if (ts->distributed && warm)
        authenticationclientNotifyPolicy(ts, 0);
    if (ts->catchup_capture_needed)
        discard authenticationclientCaptureCatchup(t);
    LOGI("AuthenticationClient: pulled %zu users from server", installed_count);
    return kAuthenticationClientFailureNone;
}

authenticationclient_failure_t authenticationclientAcceptUsersPage(tunnel_t *t, const uint8_t *data, uint32_t length,
                                                                   uint64_t config_revision, uint64_t stats_revision,
                                                                   uint64_t generation, uint64_t received_at_ms)
{
    authenticationclient_tstate_t  *ts     = tunnelGetState(t);
    authenticationclient_staging_t *stage  = &ts->staging;
    authenticationclient_failure_t  result = kAuthenticationClientFailureInvalidResponse;
    cJSON                          *json   = configLexicalParseBoundedQuietWithCleanup(
        (const char *) data, length, 10, 64 + 256 * kAuthenticationUsersPageMaxUsers, jsonWipeStrings);
    if (! cJSON_IsObject(json) || ! stage->active || stage->validated)
        goto done;
    static const char *const keys[]    = {"instance",
                                          "config-revision",
                                          "stats-revision",
                                          "total",
                                          "position",
                                          "count",
                                          "cursor",
                                          "complete",
                                          "validated",
                                          "epoch",
                                          "sequence",
                                          "digest",
                                          "server-time-ms",
                                          "accounting-time-ms",
                                          "users"};
    const bool               validated = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, "validated"));
    size_t                   fields    = 0;
    for (const cJSON *field = json->child; field != NULL; field = field->next)
    {
        bool known =
            ts->distributed && (strcmp(field->string, "policy-revision") == 0 || strcmp(field->string, "commit") == 0 ||
                                (validated && strcmp(field->string, "high-water") == 0));
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
            known |= strcmp(field->string, keys[i]) == 0;
        if (! known)
            goto done;
        ++fields;
    }
    if (fields != sizeof(keys) / sizeof(keys[0]) + (ts->distributed ? (validated ? 3U : 2U) : 0U))
        goto done;
#define FIELD(name) cJSON_GetObjectItemCaseSensitive(json, name)
    uint64_t config, stats, total, position, count, sequence, server_time, accounting_time;
    uint64_t policy = 0, commit = 0, high_water = 0;
    if (ts->distributed && (! decimal(FIELD("policy-revision"), &policy) || ! decimal(FIELD("commit"), &commit) ||
                            (validated && (! decimal(FIELD("high-water"), &high_water) || high_water < policy ||
                                           high_water < stage->observed_revision ||
                                           (policyRunMatches(ts) && high_water < ts->policy_revision)))))
        goto done;
    const cJSON *instance = FIELD("instance"), *cursor = FIELD("cursor"), *epoch = FIELD("epoch"),
                *digest = FIELD("digest"), *users = FIELD("users");
    if (! decimal(FIELD("config-revision"), &config) || config > config_revision ||
        ! decimal(FIELD("stats-revision"), &stats) || stats > stats_revision || ! decimal(FIELD("total"), &total) ||
        ! decimal(FIELD("position"), &position) || ! decimal(FIELD("count"), &count) ||
        ! decimal(FIELD("sequence"), &sequence) || ! decimal(FIELD("server-time-ms"), &server_time) ||
        ! decimal(FIELD("accounting-time-ms"), &accounting_time) || accounting_time == 0 || ! hexText(instance, 32) ||
        ! hexText(cursor, 64) || ! hexText(epoch, 64) || ! hexText(digest, 64) || ! cJSON_IsBool(FIELD("complete")) ||
        ! cJSON_IsBool(FIELD("validated")) || ! cJSON_IsArray(users))
        goto done;
    char expected_digest[65] = {0};
    asciiHexEncodeBytesLower(ts->last_ack_digest, sizeof(ts->last_ack_digest), (uint8_t *) expected_digest);
    if (strcmp(epoch->valuestring, ts->accounting_epoch) != 0 || sequence != ts->last_ack_sequence ||
        strcmp(digest->valuestring, expected_digest) != 0)
    {
        result = kAuthenticationClientFailureContinuity;
        goto done;
    }
    if (total > ts->sync_max_users || total > SIZE_MAX)
    {
        result = kAuthenticationClientFailureSyncLimit;
        goto done;
    }
    const bool first    = stage->cursor[0] == '\0';
    const bool complete = cJSON_IsTrue(FIELD("complete"));
    if (position != stage->position || position > total || count > total - position ||
        count > kAuthenticationUsersPageMaxUsers || (uint64_t) cJSON_GetArraySize(users) != count ||
        complete != (position + count == total) || strncmp(cursor->valuestring, instance->valuestring, 32) != 0 ||
        hex64(cursor->valuestring + 32) != config || hex64(cursor->valuestring + 48) != position + count ||
        (! first && (strcmp(instance->valuestring, stage->instance) != 0 || config != stage->config_revision ||
                     total != stage->total || stats != stage->stats_revision || policy != stage->policy_revision ||
                     commit != stage->commit)) ||
        validated != stage->complete || (validated && (count != 0 || ! complete)) ||
        (! validated && count == 0 && total != 0))
        goto done;
    uint64_t lengths[kAuthenticationUsersPageMaxUsers], bytes;
    if (! recordBytes(data, length, 2, count, lengths, &bytes))
        goto done;
    if (stage->encoded_bytes > ts->sync_max_bytes || bytes > ts->sync_max_bytes - stage->encoded_bytes)
    {
        result = kAuthenticationClientFailureSyncLimit;
        goto done;
    }
    if (validated)
    {
        if (strcmp(cursor->valuestring, stage->cursor) != 0)
            goto done;
        stage->validated           = true;
        stage->high_water          = high_water;
        stage->revision_generation = generation;
        if (policy == high_water)
        {
            result = installStaging(t, generation);
            goto done;
        }
    }
    else
    {
        if (! reserveRows(&stage->rows, (size_t) count) || ! usersFeedJsonRequiredIds(stage->users, users))
            goto done;
        for (size_t i = 0; i < count; ++i)
        {
            if (ts->distributed && usersGetAt(stage->users, (size_t) position + i)->membership == 0)
                goto done;
            stage->rows.clocks[stage->rows.count++] =
                (authenticationclient_page_clock_t) {.bytes              = lengths[i],
                                                     .commit             = commit,
                                                     .server_time_ms     = server_time,
                                                     .accounting_time_ms = accounting_time,
                                                     .received_at_ms     = received_at_ms};
        }
        if (first)
        {
            stage->policy_revision = policy;
            stage->commit          = commit;
            stage->total           = total;
            stage->config_revision = config;
            stage->stats_revision  = stats;
            memoryCopy(stage->instance, instance->valuestring, sizeof(stage->instance));
        }
        stage->position += count;
        stage->encoded_bytes += bytes;
        stage->complete = complete;
        memoryCopy(stage->cursor, cursor->valuestring, sizeof(stage->cursor));
    }
    result = kAuthenticationClientFailureNone;
#undef FIELD
done:
    jsonWipeStrings(json);
    cJSON_Delete(json);
    return result;
}

typedef struct authenticationclient_policy_s
{
    authenticationclient_page_clock_t clock;
    uint64_t                          id, membership, revision, cut;
    user_t                            user;
    bool                              removed;
} authenticationclient_policy_t;

static bool parsePolicy(const uint8_t *data, uint32_t length, uint64_t max_bytes, authenticationclient_policy_t *policy)
{
    cJSON *json = configLexicalParseBoundedQuietWithCleanup((const char *) data, length, 10, 256, jsonWipeStrings);
    bool   ok   = false;
    if (! cJSON_IsObject(json))
        goto done;
#define FIELD(name) cJSON_GetObjectItemCaseSensitive(json, name)
    const cJSON *row = FIELD("user");
    policy->removed  = row == NULL;
    size_t fields    = 0;
    for (const cJSON *field = json->child; field != NULL; field = field->next)
        ++fields;
    if (fields != (policy->removed ? 7 : 6) || ! decimal(FIELD("revision"), &policy->revision) ||
        policy->revision == 0 || ! decimal(FIELD("commit"), &policy->clock.commit) ||
        ! decimal(FIELD("cut"), &policy->cut) || ! decimal(FIELD("server-time-ms"), &policy->clock.server_time_ms) ||
        ! decimal(FIELD("accounting-time-ms"), &policy->clock.accounting_time_ms) ||
        policy->clock.accounting_time_ms == 0)
        goto done;
    if (policy->removed)
    {
        if (! decimal(FIELD("id"), &policy->id) || ! decimal(FIELD("membership"), &policy->membership))
            goto done;
    }
    else
    {
        uint64_t span;
        if (! cJSON_IsObject(row) || ! recordBytes(data, length, 1, 1, &span, &policy->clock.bytes) ||
            policy->clock.bytes > max_bytes || ! userCreateFromJson(&policy->user, row))
            goto done;
        policy->id         = policy->user.id;
        policy->membership = policy->user.membership;
    }
    ok = policy->id != 0 && policy->membership != 0;
#undef FIELD
done:
    jsonWipeStrings(json);
    cJSON_Delete(json);
    return ok;
}

/* Parallel row metadata follows the same swap-with-last and append as the
 * collection. Enforce the resulting image budget, never cumulative churn. */
static bool policyFits(authenticationclient_tstate_t *ts, authenticationclient_rows_t *rows, uint64_t bytes,
                       const users_sync_change_t *change, const authenticationclient_policy_t *policy)
{
    if (change->previous != NULL)
    {
        if (change->previous->membership != policy->membership)
            return false; /* Membership cannot change without a preceding retirement. */
        bytes -= rows->clocks[change->position].bytes;
    }
    else if (policy->removed || rows->count >= ts->sync_max_users || ! reserveRows(rows, 1))
        return false;
    return bytes <= ts->sync_max_bytes && policy->clock.bytes <= ts->sync_max_bytes - bytes;
}

static void commitPolicyRow(users_t *users, users_sync_change_t *change, authenticationclient_rows_t *rows,
                            uint64_t *bytes, const authenticationclient_policy_t *policy)
{
    if (change->previous != NULL)
    {
        *bytes -= rows->clocks[change->position].bytes;
        --rows->count;
        rows->clocks[change->position] = rows->clocks[rows->count];
    }
    if (! policy->removed)
    {
        rows->clocks[rows->count++] = policy->clock;
        *bytes += policy->clock.bytes;
    }
    usersCommitSyncChange(users, change);
}

static bool applyStagedPolicy(authenticationclient_tstate_t *ts, const authenticationclient_policy_t *policy)
{
    authenticationclient_staging_t *stage = &ts->staging;
    if (policy->revision <= stage->policy_revision)
        return true;
    if (policy->revision != stage->policy_revision + 1 || policy->revision > stage->high_water ||
        policy->cut != ts->last_ack_sequence || policy->clock.commit < stage->commit)
        return false;
    users_sync_change_t change;
    if (! usersPrepareSyncChange(stage->users, policy->id, policy->removed ? NULL : &policy->user, &change))
        return false;
    if (! policyFits(ts, &stage->rows, stage->encoded_bytes, &change, policy))
    {
        usersDiscardSyncChange(&change);
        return false;
    }
    commitPolicyRow(stage->users, &change, &stage->rows, &stage->encoded_bytes, policy);
    stage->policy_revision = policy->revision;
    stage->commit          = policy->clock.commit;
    return true;
}

/* The active and baseline collections share the users_lock publication
 * boundary. Reserve both slots and every index before touching the ledger.
 * No table-wide credential derivation or copy occurs on this path. */
static bool applyLivePolicyLocked(authenticationclient_tstate_t *ts, const authenticationclient_policy_t *policy,
                                  bool *recheck)
{
    users_sync_change_t active = {0}, baseline = {0};
    const user_t       *source = policy->removed ? NULL : &policy->user;
    if (! usersPrepareSyncChange(ts->users, policy->id, source, &active) ||
        ! policyFits(ts, &ts->rows, ts->encoded_bytes, &active, policy) ||
        ! usersPrepareSyncChange(ts->sync_baseline_users, policy->id, source, &baseline) ||
        ! authenticationclientLedgerPrepareUserLocked(ts, active.previous, active.replacement))
    {
        usersDiscardSyncChange(&active);
        usersDiscardSyncChange(&baseline);
        return false;
    }

    const uint64_t generation  = nextUsersGeneration(ts);
    user_t        *replacement = active.replacement;
    if (replacement != NULL)
    {
        replacement->runtime.identity_generation_floor  = generation;
        replacement->runtime.wireguard_generation_floor = generation;
        const authenticationclient_page_clock_t *clock  = &policy->clock;
        uint64_t                                 cut    = policy->cut;
        if (active.previous != NULL)
        {
            usersMoveRuntimeStateWithLocks(replacement, active.previous);
            /* A newer ACK can overtake a retained policy change. Keep that
             * accepted balance and merge the independent, newer policy. */
            if (clock->commit < replacement->runtime.balance_revision)
            {
                assert(baseline.previous != NULL);
                replacement->stats.traffic = baseline.replacement->stats.traffic = baseline.previous->stats.traffic;
                cut                                                              = max(cut, ts->last_ack_sequence);
            }
        }
        authenticationclientLedgerRebaseLocked(
            ts, replacement, cut, clock->commit, clock->accounting_time_ms, clock->received_at_ms);
        userInstallClientClock(replacement, clock->server_time_ms, clock->accounting_time_ms, clock->received_at_ms);
        *recheck = active.previous != NULL && userRuntimeShouldClose(replacement, authenticationclientLocalTimeMS());
    }
    else
    {
        *recheck = true;
    }
    commitPolicyRow(ts->users, &active, &ts->rows, &ts->encoded_bytes, policy);
    usersCommitSyncChange(ts->sync_baseline_users, &baseline);
    if (replacement != NULL)
        userActivityAttach(ts->activity, replacement);
    ts->policy_revision = policy->revision;
    ts->policy_commit   = policy->clock.commit;
    atomicStoreU64(&ts->users_generation, generation);
    return true;
}

/* A warm replacement may cover a history gap. Apply negative evidence to
 * the installed identity immediately, without advancing across the gap or
 * admitting any account from a partially received image. */
static bool revokeDuringGapLocked(authenticationclient_tstate_t *ts, authenticationclient_policy_t *policy)
{
    user_t *current = usersLookupByIdentifier(ts->users, policy->id);
    if (current == NULL)
        return false;
    /* A replacement membership proves retirement of the cached one even
     * when the replacement itself is enabled. */
    if (! policy->removed && current->membership == policy->membership)
    {
        userInstallClientClock(&policy->user,
                               policy->clock.server_time_ms,
                               policy->clock.accounting_time_ms,
                               policy->clock.received_at_ms);
        if (! userRuntimeShouldClose(&policy->user, authenticationclientLocalTimeMS()))
            return false;
    }
    userSetEnabled(current, false);
    return true;
}

bool authenticationclientApplyPolicy(tunnel_t *t, const uint8_t *data, uint32_t length, uint64_t received_at_ms)
{
    authenticationclient_tstate_t  *ts     = tunnelGetState(t);
    authenticationclient_staging_t *stage  = &ts->staging;
    authenticationclient_policy_t   policy = {.clock = {.received_at_ms = received_at_ms}};
    bool                            ok     = false;
    if (! ts->distributed || (! ts->users_loaded && ! stage->active) ||
        ! parsePolicy(data, length, ts->sync_max_bytes, &policy) ||
        (policy.cut > ts->last_ack_sequence && (ts->pending_batch == NULL || policy.cut != ts->next_batch_sequence)))
        goto done;

    /* After terminal validation the finite suffix is replayed into staging.
     * Earlier urgent notifications may already have reached the warm cache. */
    if (stage->active)
    {
        stage->observed_revision = max(stage->observed_revision, policy.revision);
        if (stage->validated && ! applyStagedPolicy(ts, &policy))
            goto done;
    }
    const bool same_run = policyRunMatches(ts);
    if (ts->users_loaded && (! same_run || policy.revision > ts->policy_revision))
    {
        bool recheck = false;
        if (policy.clock.commit < ts->policy_commit)
            goto done;
        rwlockWriteLock(&ts->users_lock);
        if (same_run && policy.revision == ts->policy_revision + 1)
            ok = applyLivePolicyLocked(ts, &policy, &recheck);
        else if (stage->active)
        {
            recheck = revokeDuringGapLocked(ts, &policy);
            ok      = true;
        }
        rwlockWriteUnlock(&ts->users_lock);
        if (! ok)
            goto done;
        if (recheck)
            authenticationclientNotifyPolicy(ts, policy.id);
    }
    ok = ! stage->validated || stage->policy_revision != stage->high_water ||
         installStaging(t, stage->revision_generation) == kAuthenticationClientFailureNone;
done:
    userDestroy(&policy.user);
    return ok;
}
