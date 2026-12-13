#include "snapshot.h"

#include "AuthenticationServer/api.h"
#include "wfrand.h"

void authenticationserverSnapshotRelease(authenticationserver_tstate_t *ts, authenticationserver_session_t *session)
{
    authenticationserver_snapshot_t *snapshot = session->snapshot;
    if (snapshot == NULL)
        return;
    session->snapshot = NULL;
    assert(snapshot->refs != 0);
    if (--snapshot->refs != 0)
        return;
    assert(ts->snapshot_bytes >= snapshot->charge);
    ts->snapshot_bytes -= snapshot->charge;
    memorySecureZero(snapshot->rows, snapshot->capacity);
    memoryFree(snapshot->rows);
    memoryFree(snapshot->offsets);
    memoryFree(snapshot);
}

void authenticationserverSnapshotsExpire(authenticationserver_tstate_t *ts, uint64_t now_ms)
{
    const uint64_t timeout = ts->snapshot_idle_timeout_ms != 0 ? ts->snapshot_idle_timeout_ms
                                                               : kAuthenticationServerDefaultSnapshotIdleTimeoutMs;
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
    {
        authenticationserver_session_t *session = ts->sessions[i];
        if (session->snapshot != NULL && now_ms - session->snapshot_last_page_ms >= timeout)
            authenticationserverSnapshotRelease(ts, session);
    }
}

static const char *captureSnapshot(authenticationserver_tstate_t *ts, authenticationserver_session_t *session)
{
    const size_t maximum =
        ts->snapshot_max_bytes != 0 ? ts->snapshot_max_bytes : kAuthenticationServerDefaultSnapshotMaxBytes;
    const size_t count = usersCount(&ts->store.users);
    size_t       offsets_bytes;
    if (count == SIZE_MAX || ! memoryTryComputeArraySize(count + 1U, sizeof(size_t), &offsets_bytes) ||
        ts->snapshot_bytes > maximum || sizeof(authenticationserver_snapshot_t) > maximum - ts->snapshot_bytes ||
        offsets_bytes > maximum - ts->snapshot_bytes - sizeof(authenticationserver_snapshot_t))
        return "snapshot-resource-limit";
    size_t available = maximum - ts->snapshot_bytes - sizeof(authenticationserver_snapshot_t) - offsets_bytes;
    size_t capacity = 0, largest_row = 0;
    for (size_t i = 0; i < count; ++i)
    {
        size_t size;
        if (userMeasureExportUpperBound(usersGetAtConst(&ts->store.users, i), &size) != kUserPublicOk)
            return "invalid-user-record";
        if (size > ts->max_user_export_bytes)
            return "user-too-large";
        /* cJSON's preallocated printer needs five spare bytes. Every stored
         * row keeps one NUL; reserve all five so no row can overlap capacity. */
        if (size > available || available - size < 5U)
            return "snapshot-resource-limit";
        capacity += size + 5U;
        available -= size + 5U;
        largest_row = max(largest_row, size);
    }
    /* Full user JSON has fewer than 128 fixed nodes/keys. The scalar-only
     * measurement printer and key storage fit in 16 KiB; arbitrary copied
     * strings are bounded by the row's encoded upper bound. The row prints
     * directly into final storage, without a second table or blob allocation. */
    const size_t fixed_scratch = 128U * sizeof(cJSON) + 16384U;
    if (largest_row > available || fixed_scratch > available - largest_row)
        return "snapshot-resource-limit";
    const size_t scratch = fixed_scratch + largest_row;
    const size_t charge  = sizeof(authenticationserver_snapshot_t) + offsets_bytes + capacity;
    ts->snapshot_bytes += charge + scratch;
    authenticationserver_snapshot_t *snapshot = memoryAllocateZero(sizeof(*snapshot));

    *snapshot = (authenticationserver_snapshot_t) {
        .refs            = 1,
        .count           = count,
        .charge          = charge,
        .capacity        = capacity,
        .offsets         = memoryAllocate(offsets_bytes),
        .rows            = capacity != 0 ? memoryAllocate(capacity) : NULL,
        .config_revision = ts->store.config_revision,
        .stats_revision  = ts->store.stats_revision,
    };
    session->snapshot = snapshot;

    size_t      used  = 0;
    const char *error = NULL;
    for (size_t i = 0; i < count; ++i)
    {
        cJSON                     *row = NULL;
        size_t                     encoded;
        const user_public_result_t result =
            usersCopyFullUserJsonAt(&ts->store.users, i, ts->max_user_export_bytes, &row, &encoded);
        if (result != kUserPublicOk)
        {
            error = result == kUserPublicTooLarge ? "user-too-large" : "invalid-user-record";
            break;
        }
        assert(encoded + 5U <= capacity - used && encoded + 5U <= INT_MAX);
        const bool printed = cJSON_PrintPreallocated(row, snapshot->rows + used, (int) (encoded + 5U), false);
        authenticationserverWipeJsonStrings(row);
        cJSON_Delete(row);
        if (! printed)
        {
            error = "invalid-user-record";
            break;
        }
        snapshot->offsets[i] = used;
        used += encoded + 1U;
    }
    snapshot->offsets[count] = used;
    ts->snapshot_bytes -= scratch;
    if (error != NULL)
        authenticationserverSnapshotRelease(ts, session);
    return error;
}

const char *authenticationserverSnapshotAcquire(authenticationserver_tstate_t  *ts,
                                                authenticationserver_session_t *session)
{
    authenticationserverSnapshotRelease(ts, session);
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
    {
        authenticationserver_snapshot_t *other = ts->sessions[i]->snapshot;
        if (other != NULL && other->config_revision == ts->store.config_revision &&
            other->stats_revision == ts->store.stats_revision)
        {
            ++other->refs;
            session->snapshot = other;
            break;
        }
    }
    if (session->snapshot == NULL)
    {
        const char *error = captureSnapshot(ts, session);
        if (error != NULL)
            return error;
    }

    /* Even identical shared rows need distinct cursor identities. A delayed
     * validation from an earlier traversal must never release the new one. */
    getRandomBytes(session->traversal_id, sizeof(session->traversal_id));
    session->snapshot_sequence = session->accounting_client->last_sequence;
    return NULL;
}
