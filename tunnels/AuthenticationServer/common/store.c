#include "store_internal.h"

#include "AuthenticationServer/api.h"
#include "loggers/network_logger.h"

/* The primary is an immutable checkpoint. Each subsequent transaction has one
 * monotonically increasing commit number, independent of the edit token. A
 * crash between checkpoint publication and WAL rotation leaves a harmless
 * prefix. Never skip a gap in the suffix or replay it against another store. */
static const char *storeString(const cJSON *object, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsString(item) ? item->valuestring : NULL;
}

static bool storeNumber(const cJSON *object, const char *key, uint64_t *value)
{
    return getUint64FromJson(value, cJSON_GetObjectItemCaseSensitive(object, key));
}

static bool storeHex(const cJSON *object, const char *key, uint8_t *bytes, size_t count)
{
    const char *text = storeString(object, key);
    return text != NULL && strlen(text) == count * 2U &&
           asciiHexDecodeBytes((const uint8_t *) text, count * 2U, bytes, count);
}

static void storeSetHex(cJSON *object, const char *key, const uint8_t digest[SHA256_DIGEST_SIZE])
{
    char hex[65] = {0};
    asciiHexEncodeBytesLower(digest, SHA256_DIGEST_SIZE, (uint8_t *) hex);
    discard cJSON_AddStringToObject(object, key, hex);
}

static void storeFreeJson(cJSON *object)
{
    authenticationserverWipeJsonStrings(object);
    cJSON_Delete(object);
}

static bool storeImageDigest(const cJSON *image, sha256_hash_t *digest)
{
    char *text = cJSON_PrintUnformatted(image);
    if (text == NULL)
        return false;
    size_t length = strlen(text);
    bool   ok     = wCryptoSHA256(digest, (const uint8_t *) text, length) == kWCryptoOk;
    memorySecureZero(text, length);
    cJSON_free(text);
    return ok;
}

static authenticationserver_checkpoint_t *storeCheckpoint(authenticationserver_storage_t *storage, const char *name,
                                                          bool create)
{
    for (authenticationserver_checkpoint_t *item = storage->producers; item != NULL; item = item->next)
        if (strcmp(item->name, name) == 0)
            return item;
    if (! create)
        return NULL;
    authenticationserver_checkpoint_t *item = memoryAllocateZero(sizeof(*item));
    item->name                              = stringDuplicate(name);
    item->next                              = storage->producers;
    storage->producers                      = item;
    return item;
}

static void storeClearCheckpoints(authenticationserver_storage_t *storage)
{
    while (storage->producers != NULL)
    {
        authenticationserver_checkpoint_t *item = storage->producers;
        storage->producers                      = item->next;
        memoryFree(item->name);
        memorySecureZero(item, sizeof(*item));
        memoryFree(item);
    }
}

static bool storeReadCheckpoint(authenticationserver_storage_t *storage, const cJSON *record)
{
    const char *name = storeString(record, "name");
    uint8_t     decoded[32];
    if (name == NULL || *name == '\0' || ! storeHex(record, "epoch", decoded, sizeof(decoded)) ||
        storeCheckpoint(storage, name, false) != NULL)
        return false;
    authenticationserver_checkpoint_t *item = storeCheckpoint(storage, name, true);
    memoryCopy(item->epoch, storeString(record, "epoch"), sizeof(item->epoch));
    return storeNumber(record, "sequence", &item->sequence) &&
           storeHex(record, "digest", item->digest, sizeof(item->digest)) &&
           (item->sequence != 0 || memoryEqual(item->digest, (uint8_t[SHA256_DIGEST_SIZE]) {0}, sizeof(item->digest)));
}

bool authenticationserverStoreWriteImage(authenticationserver_tstate_t *ts, cJSON *json, bool portable)
{
    authenticationserver_storage_t *storage = ts->storage;
    assert(storage != NULL);
    const cJSON *row;
    cJSON_ArrayForEach(row, cJSON_GetObjectItemCaseSensitive(json, "users"))
    {
        uint64_t membership;
        if (! storeNumber(row, "membership", &membership) || membership == 0 || membership > ts->commit_revision)
            return false;
    }
    cJSON  *meta = cJSON_AddObjectToObject(json, "waterwall-store");
    discard cJSON_AddStringToObject(meta, "lineage", ts->lineage);
    discard jsonAddUint64ToObject(meta, "commit", ts->commit_revision);
    discard jsonAddUint64ToObject(meta, "config", ts->store.config_revision);
    discard jsonAddUint64ToObject(meta, "stats", ts->store.stats_revision);
    discard cJSON_AddBoolToObject(meta, "portable", portable);
    cJSON  *producers = cJSON_AddArrayToObject(meta, "producers");
    for (authenticationserver_checkpoint_t *item = storage->producers; item != NULL; item = item->next)
    {
        char epoch[65] = {0};
        memoryCopy(epoch, item->epoch, sizeof(item->epoch));
        cJSON  *producer = cJSON_CreateObject();
        discard cJSON_AddStringToObject(producer, "name", item->name);
        discard cJSON_AddStringToObject(producer, "epoch", epoch);
        discard jsonAddUint64ToObject(producer, "sequence", item->sequence);
        storeSetHex(producer, "digest", item->digest);
        discard cJSON_AddItemToArray(producers, producer);
    }
    sha256_hash_t digest;
    if (! storeImageDigest(json, &digest))
        return false;
    storeSetHex(json, "sha256", digest.bytes);
    return true;
}

bool authenticationserverStoreReadImage(authenticationserver_tstate_t *ts, users_t *users, cJSON *json)
{
    authenticationserver_storage_t *storage = ts->storage;
    cJSON                          *meta    = cJSON_GetObjectItemCaseSensitive(json, "waterwall-store");
    const cJSON                    *rows    = cJSON_GetObjectItemCaseSensitive(json, "users");
    if (meta == NULL || rows == NULL)
    {
        if (storage->restoring || authenticationJournalSize(storage->journal) != 0 ||
            (rows != NULL && cJSON_GetObjectItemCaseSensitive(json, "sha256") != NULL))
            return false;
        for (size_t i = 0; i < usersCount(users); ++i)
            usersGetAt(users, i)->membership = 1;
        return true;
    }
    sha256_hash_t expected, actual;
    if (! cJSON_IsArray(rows) || (! storage->restoring && ! authenticationJournalPresent(storage->journal)) ||
        ! storeHex(json, "sha256", expected.bytes, sizeof(expected.bytes)))
        return false;
    cJSON_DeleteItemFromObjectCaseSensitive(json, "sha256");
    uint8_t      lineage[16];
    const cJSON *producers = cJSON_GetObjectItemCaseSensitive(meta, "producers");
    const cJSON *portable  = cJSON_GetObjectItemCaseSensitive(meta, "portable");
    if (! storeImageDigest(json, &actual) || ! wCryptoEqual(expected.bytes, actual.bytes, SHA256_DIGEST_SIZE) ||
        ! cJSON_IsObject(meta) || ! cJSON_IsArray(producers) || ! cJSON_IsBool(portable) ||
        (cJSON_IsTrue(portable) != storage->restoring) || (storage->initializing && ! storage->restoring) ||
        ! storeHex(meta, "lineage", lineage, sizeof(lineage)) || ! storeNumber(meta, "commit", &ts->commit_revision) ||
        ts->commit_revision == 0 || ! storeNumber(meta, "config", &ts->store.config_revision) ||
        ts->store.config_revision == 0 || ! storeNumber(meta, "stats", &ts->store.stats_revision) ||
        ts->store.stats_revision == 0)
        return false;
    memoryCopy(ts->lineage, storeString(meta, "lineage"), sizeof(ts->lineage));
    const cJSON *producer;
    cJSON_ArrayForEach(producer, producers) if (! storeReadCheckpoint(storage, producer)) return false;
    for (size_t i = 0; i < usersCount(users); ++i)
    {
        uint64_t membership = usersGetAt(users, i)->membership;
        if (membership == 0 || membership > ts->commit_revision)
            return false;
    }
    storage->managed = true;
    return true;
}

bool authenticationserverStoreNewLineage(authenticationserver_tstate_t *ts)
{
    assert(ts->storage != NULL);
    uint8_t identifier[16];
    if (! secureRandomBytes(identifier, sizeof(identifier)))
        return false;
    asciiHexEncodeBytesLower(identifier, sizeof(identifier), (uint8_t *) ts->lineage);
    ts->lineage[32] = '\0';
    storeClearCheckpoints(ts->storage);
    for (uint32_t i = 0; i < ts->auth_clients_count; ++i)
    {
        authenticationserver_auth_client_t *client = &ts->auth_clients[i];
        memoryZero(client->accounting_epoch, sizeof(client->accounting_epoch));
        memoryZero(client->last_digest, sizeof(client->last_digest));
        client->last_sequence = 0;
    }
    ts->storage->managed = false;
    ts->commit_revision  = 1;
    for (size_t i = 0; i < usersCount(&ts->store.users); ++i)
        usersGetAt(&ts->store.users, i)->membership = 1;
    return true;
}

static bool storeAppend(authenticationserver_tstate_t *ts, cJSON *record, bool provisional)
{
    discard cJSON_AddStringToObject(record, "lineage", ts->lineage);
    discard jsonAddUint64ToObject(record, "commit", ts->commit_revision + 1U);
    char   *text = cJSON_PrintUnformatted(record);
    storeFreeJson(record);
    if (text == NULL)
        return false;
    size_t length = strlen(text);
    /* Enrollment and billing still expose the previous consistent state.
     * API edits have provisional indexed values which must remain hidden. */
    bool yield = ! provisional && ts->storage->writer_owned;
    if (yield)
        rwlockWriteUnlock(&ts->state_lock);
    bool committed = authenticationJournalAppend(ts->storage->journal, (const uint8_t *) text, length);
    if (! committed && authenticationJournalRequiresReplacement(ts->storage->journal))
    {
        /* Neither commit nor definite refusal. A shutdown save could now
         * destroy the only evidence required to settle a producer's retry. */
        LOGF("AuthenticationServer: journal rollback failed, recovery required");
        abortProgramNow(1);
    }
    if (yield)
        rwlockWriteLock(&ts->state_lock);
    memorySecureZero(text, length);
    cJSON_free(text);
    if (committed)
    {
        ++ts->commit_revision;
        ts->database_dirty = true;
    }
    else
        LOGE("AuthenticationServer: journal commit refused");
    return committed;
}

/* The first write converts an imported primary into a complete checkpoint
 * before it can have a journal suffix. A constructor rollback leaves the
 * import and its recovery copy intact. Reserve capacity for one maximal write. */
bool authenticationserverStorePrepare(authenticationserver_tstate_t *ts)
{
    if (ts->commit_revision == UINT64_MAX)
        return false;
    if (ts->storage == NULL)
        return true;
    authentication_journal_t *journal = ts->storage->journal;
    if (ts->storage->managed && ! authenticationJournalRequiresReplacement(journal) &&
        authenticationJournalSize(journal) < kAuthenticationJournalSizeLimit / 2U)
        return true;
    return authenticationserverSaveDatabaseLocked(ts) && ts->storage->managed &&
           ! authenticationJournalRequiresReplacement(journal);
}

void authenticationserverStoreCompactionComplete(authenticationserver_tstate_t *ts)
{
    if (ts->storage == NULL)
        return;
    ts->storage->managed              = true;
    authentication_journal_t *journal = ts->storage->journal;
    if ((authenticationJournalSize(journal) != 0 || authenticationJournalRequiresReplacement(journal)) &&
        ! authenticationJournalReplace(journal, NULL, 0))
        LOGW("AuthenticationServer: could not durably compact the checkpointed journal");
}

bool authenticationserverStoreEnroll(authenticationserver_tstate_t            *ts,
                                     const authenticationserver_auth_client_t *client, const uint8_t epoch[64])
{
    if (! authenticationserverStorePrepare(ts))
        return false;
    if (ts->storage == NULL)
    {
        ++ts->commit_revision;
        return true;
    }

    char epoch_text[65] = {0};
    memoryCopy(epoch_text, epoch, 64);
    cJSON  *record = cJSON_CreateObject();
    discard cJSON_AddStringToObject(record, "producer", client->name);
    discard cJSON_AddStringToObject(record, "epoch", epoch_text);
    if (! storeAppend(ts, record, false))
        return false;
    authenticationserver_checkpoint_t *item = storeCheckpoint(ts->storage, client->name, true);
    memoryCopy(item->epoch, epoch, sizeof(item->epoch));
    item->sequence = 0;
    memoryZero(item->digest, sizeof(item->digest));
    return true;
}

bool authenticationserverStoreUsage(authenticationserver_tstate_t *ts, const authenticationserver_auth_client_t *client,
                                    uint64_t sequence, const uint8_t digest[SHA256_DIGEST_SIZE],
                                    const uint8_t *request_data, uint32_t request_data_len, uint64_t accounting_now)
{
    if (ts->store.stats_revision == UINT64_MAX)
        return false;
    if (! authenticationserverStorePrepare(ts))
        return false;
    if (ts->storage == NULL)
    {
        ++ts->commit_revision;
        return true;
    }
    authenticationserver_checkpoint_t *item = storeCheckpoint(ts->storage, client->name, false);
    if (item == NULL || item->sequence == UINT64_MAX || sequence != item->sequence + 1 ||
        ! memoryEqual(item->epoch, client->accounting_epoch, sizeof(item->epoch)))
        return false;
    /* Preserve the exact digest and receipt clamp across replay, including
     * producer batches encoded differently on a later transport retry. */
    cJSON  *record = cJSON_CreateObject();
    discard cJSON_AddStringToObject(record, "producer", client->name);
    discard jsonAddUint64ToObject(record, "at", accounting_now);
    storeSetHex(record, "digest", digest);
    char *body = memoryAllocate((size_t) request_data_len + 1);
    memoryCopy(body, request_data, request_data_len);
    body[request_data_len] = '\0';
    discard cJSON_AddRawToObject(record, "batch", body);
    memorySecureZero(body, request_data_len);
    memoryFree(body);
    if (! storeAppend(ts, record, false))
        return false;
    item->sequence = sequence;
    memoryCopy(item->digest, digest, sizeof(item->digest));
    return true;
}

static bool storeReplayUsage(authenticationserver_tstate_t *ts, const cJSON *record, const cJSON *batch,
                             authenticationserver_checkpoint_t *item)
{
    uint64_t     at, sequence;
    const char  *epoch = storeString(batch, "epoch");
    const cJSON *rows  = cJSON_GetObjectItemCaseSensitive(batch, "users");
    if (epoch == NULL || strlen(epoch) != 64 || ! memoryEqual(item->epoch, epoch, 64) ||
        ! storeNumber(record, "at", &at) || at == 0 || ! storeNumber(batch, "sequence", &sequence) ||
        item->sequence == UINT64_MAX || sequence != item->sequence + 1 ||
        ! storeHex(record, "digest", item->digest, sizeof(item->digest)) || ts->store.stats_revision == UINT64_MAX ||
        ! cJSON_IsArray(rows) || rows->child == NULL || cJSON_GetArraySize(rows) > kAuthenticationServerMaxBatchEntries)
        return false;
    const cJSON *row;
    cJSON_ArrayForEach(row, rows)
    {
        uint64_t id, up, down, first, membership;
        if (! storeNumber(row, "id", &id) || ! storeNumber(row, "up", &up) || ! storeNumber(row, "down", &down) ||
            ! storeNumber(row, "first-usage-at-ms", &first) || first == 0)
            return false;
        user_t *user = usersLookupByIdentifier(&ts->store.users, id);
        if (user == NULL || ! storeNumber(row, "membership", &membership) || ! membership ||
            membership != user->membership)
            return false;
        userAddTraffic(user, up, down);
        userMergeFirstUsage(user, min(first, at));
    }
    ++ts->store.stats_revision;
    item->sequence = sequence;
    return true;
}

static bool storeApplyUser(users_t *users, user_t *target, const user_t *previous)
{
    user_update_t update = {.mask = kUserUpdatePassword | kUserUpdateName | kUserUpdateEmail | kUserUpdateNotes |
                                    kUserUpdateGid | kUserUpdateEnabled | kUserUpdateLimit | kUserUpdateTimeInfo |
                                    kUserUpdateStats | kUserUpdateRecordStatInterval | kUserUpdateWireGuardAllowedIps,
                            .password                = previous->password,
                            .name                    = previous->name,
                            .email                   = previous->email,
                            .notes                   = previous->notes,
                            .wireguard_allowed_ips   = previous->wireguard_allowed_ips,
                            .gid                     = previous->gid,
                            .enabled                 = previous->enabled,
                            .limit                   = previous->limit,
                            .timeinfo                = previous->timeinfo,
                            .stats                   = previous->stats,
                            .record_stat_interval_ms = previous->record_stat_interval_ms};
    return usersUpdateUser(users, target, &update);
}

static bool storeReplayAccount(authenticationserver_tstate_t *ts, const cJSON *record, const cJSON *row)
{
    user_t       candidate;
    const cJSON *reset = cJSON_GetObjectItemCaseSensitive(record, "reset");
    if (ts->store.config_revision == UINT64_MAX || ! cJSON_IsBool(reset) ||
        (cJSON_IsTrue(reset) && ts->store.stats_revision == UINT64_MAX) || ! userCreateFromJson(&candidate, row))
        return false;
    size_t  size;
    bool    ok = userMeasureExportUpperBound(&candidate, &size) == kUserPublicOk && size <= ts->max_user_export_bytes;
    user_t *existing = usersLookupByIdentifier(&ts->store.users, candidate.id);
    if (existing == NULL)
        ok = ok && candidate.membership == ts->commit_revision + 1U && ! cJSON_IsTrue(reset) &&
             usersAddUserChecked(&ts->store.users, &candidate) == kUsersAddResultOk;
    else
        ok = ok && candidate.membership == existing->membership &&
             storeApplyUser(&ts->store.users, existing, &candidate);
    userDestroy(&candidate);
    if (! ok)
        return false;
    ++ts->store.config_revision;
    if (cJSON_IsTrue(reset))
        ++ts->store.stats_revision;
    return true;
}

static bool storeCanRetire(authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership)
{
    if (id == 0 || membership == 0 || ts->store.config_revision == UINT64_MAX)
        return false;
    const user_t *user = usersLookupByIdentifierConst(&ts->store.users, id);
    return user != NULL && user->membership == membership;
}

static bool storeReplayRecord(authenticationserver_tstate_t *ts, const cJSON *record)
{
    const cJSON *retire = cJSON_GetObjectItemCaseSensitive(record, "retire");
    if (retire != NULL)
    {
        uint64_t id, membership;
        if (cJSON_GetArraySize(record) != 3 || ! cJSON_IsObject(retire) || cJSON_GetArraySize(retire) != 2 ||
            ! storeNumber(retire, "id", &id) || ! storeNumber(retire, "membership", &membership) ||
            ! storeCanRetire(ts, id, membership) || ! usersRemoveUserByIdentifier(&ts->store.users, id))
            return false;
        ++ts->store.config_revision;
        return true;
    }
    const cJSON *row = cJSON_GetObjectItemCaseSensitive(record, "account");
    if (row != NULL)
        return storeReplayAccount(ts, record, row);
    const char *producer = storeString(record, "producer");
    if (producer == NULL || *producer == '\0')
        return false;
    const cJSON *batch = cJSON_GetObjectItemCaseSensitive(record, "batch");
    if (batch != NULL)
    {
        authenticationserver_checkpoint_t *item = storeCheckpoint(ts->storage, producer, false);
        return item != NULL && storeReplayUsage(ts, record, batch, item);
    }
    uint8_t decoded[32];
    if (! storeHex(record, "epoch", decoded, sizeof(decoded)))
        return false;
    authenticationserver_checkpoint_t *item = storeCheckpoint(ts->storage, producer, true);
    memoryCopy(item->epoch, storeString(record, "epoch"), sizeof(item->epoch));
    item->sequence = 0;
    memoryZero(item->digest, sizeof(item->digest));
    return true;
}

static bool storeReplay(void *context, const uint8_t *bytes, size_t length)
{
    authenticationserver_tstate_t *ts     = context;
    cJSON                         *record = configLexicalParseBoundedQuietWithCleanup((const char *) bytes,
                                                              length,
                                                              8,
                                                              128U + 12U * kAuthenticationServerMaxBatchEntries,
                                                              authenticationserverWipeJsonStrings);
    if (record == NULL)
        return false;
    uint64_t    revision = 0;
    const char *lineage = storeString(record, "lineage");
    bool        ok = lineage != NULL && strcmp(ts->lineage, lineage) == 0 && storeNumber(record, "commit", &revision) &&
              revision > ts->storage->last_replayed;
    if (ok)
        ts->storage->last_replayed = revision;
    if (ok && revision > ts->commit_revision)
    {
        ok = revision == ts->commit_revision + 1U && storeReplayRecord(ts, record);
        if (ok)
        {
            ts->commit_revision = revision;
            ts->database_dirty  = true;
        }
    }
    storeFreeJson(record);
    return ok;
}

bool authenticationserverStoreAcquire(authenticationserver_tstate_t *ts)
{
    size_t length = strlen(ts->db_path);
    if (length == 0 || length > SIZE_MAX - sizeof(".wal"))
        return false;
    char *path = memoryAllocate(length + sizeof(".wal"));
    memoryCopy(path, ts->db_path, length);
    memoryCopy(path + length, ".wal", sizeof(".wal"));
    ts->storage = memoryAllocateZero(sizeof(*ts->storage));
    if (! mutexTryInit(&ts->storage->writer))
    {
        memoryFree(ts->storage);
        memoryFree(path);
        ts->storage = NULL;
        return false;
    }
    ts->storage->journal = authenticationJournalLock(path);
    memoryFree(path);
    if (ts->storage->journal == NULL)
    {
        LOGE("AuthenticationServer: could not exclusively lock the account store");
        return false;
    }
    return true;
}

bool authenticationserverStoreOpen(authenticationserver_tstate_t *ts)
{
    if (! authenticationserverStoreAcquire(ts) || ! authenticationserverLoadDatabase(ts))
        return false;
    ts->database_loaded = true;
    if ((! ts->storage->managed && ! authenticationserverStoreNewLineage(ts)) ||
        ! authenticationJournalRecover(ts->storage->journal, storeReplay, ts))
    {
        LOGE("AuthenticationServer: store recovery failed, preserving journal and primary");
        return false;
    }
    for (uint32_t i = 0; i < ts->auth_clients_count; ++i)
    {
        authenticationserver_auth_client_t *client = &ts->auth_clients[i];
        authenticationserver_checkpoint_t  *item   = storeCheckpoint(ts->storage, client->name, false);
        if (item != NULL)
        {
            memoryCopy(client->accounting_epoch, item->epoch, sizeof(item->epoch));
            client->last_sequence = item->sequence;
            memoryCopy(client->last_digest, item->digest, sizeof(item->digest));
        }
    }
    return true;
}

void authenticationserverStoreClose(authenticationserver_tstate_t *ts)
{
    if (ts->storage == NULL)
        return;
    storeClearCheckpoints(ts->storage);
    authenticationJournalClose(ts->storage->journal);
    mutexDestroy(&ts->storage->writer);
    memoryFree(ts->storage);
    ts->storage = NULL;
}

bool authenticationserverStoreSave(authenticationserver_tstate_t *ts)
{
    if (! ts->database_loaded || ts->commit_revision == UINT64_MAX)
        return false;
    ++ts->commit_revision;
    if (authenticationserverSaveDatabaseLocked(ts))
        return true;
    --ts->commit_revision;
    return false;
}

bool authenticationserverStoreIsManaged(const authenticationserver_tstate_t *ts)
{
    return ts->storage != NULL && ts->storage->managed;
}

bool authenticationserverStoreBeginEdit(authenticationserver_tstate_t *ts, uint64_t id,
                                        authenticationserver_edit_t *edit)
{
    if (! authenticationserverStorePrepare(ts))
        return false;
    if (ts->storage == NULL)
        return true;
    user_t *user = usersLookupByIdentifier(&ts->store.users, id);
    if (user == NULL)
        return true; /* Let the actual mutation report the unknown ID. */
    edit->copied = userCopy(&edit->previous, user);
    return edit->copied;
}

void authenticationserverStoreEndEdit(authenticationserver_edit_t *edit)
{
    if (edit->copied)
        userDestroy(&edit->previous);
}

static bool storeAppendAccount(authenticationserver_tstate_t *ts, user_t *user, bool reset)
{
    cJSON *row = userToJson(user);
    if (row == NULL)
        return false;
    cJSON  *record = cJSON_CreateObject();
    discard cJSON_AddItemToObject(record, "account", row);
    discard cJSON_AddBoolToObject(record, "reset", reset);
    return storeAppend(ts, record, true);
}

bool authenticationserverStoreCommitEdit(authenticationserver_tstate_t *ts, uint64_t id,
                                         authenticationserver_edit_t *edit, bool reset)
{
    if (ts->storage == NULL)
    {
        ++ts->commit_revision;
        return true;
    }
    user_t *user = usersLookupByIdentifier(&ts->store.users, id);
    if (storeAppendAccount(ts, user, reset))
        return true;
    /* The transaction has not been published outside state_lock. Restore the
     * same indexed object, including both counters on a rejected reset. */
    if (! edit->copied || ! storeApplyUser(&ts->store.users, user, &edit->previous))
    {
        LOGF("AuthenticationServer: failed to restore unpublished account edit");
        abortProgramNow(1);
    }
    return false;
}

bool authenticationserverStoreCommitCreate(authenticationserver_tstate_t *ts, uint64_t id)
{
    user_t *user = usersLookupByIdentifier(&ts->store.users, id);
    rwlockWriteLock(&user->lock);
    user->membership = ts->storage == NULL ? ts->store.config_revision + 1U : ts->commit_revision + 1U;
    rwlockWriteUnlock(&user->lock);
    if (ts->storage == NULL)
    {
        ++ts->commit_revision;
        return true;
    }
    if (storeAppendAccount(ts, user, false))
        return true;
    usersRollbackUnpublishedLastUserByIdentifier(&ts->store.users, id);
    return false;
}

bool authenticationserverStoreRetire(authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership)
{
    if (! storeCanRetire(ts, id, membership) || ! authenticationserverStorePrepare(ts))
        return false;
    if (ts->storage != NULL)
    {
        /* The writer pins this membership while the old committed account
         * remains readable. No borrowed pointer survives the flush. */
        cJSON  *record = cJSON_CreateObject();
        cJSON  *retire = cJSON_AddObjectToObject(record, "retire");
        discard jsonAddUint64ToObject(retire, "id", id);
        discard jsonAddUint64ToObject(retire, "membership", membership);
        if (! storeAppend(ts, record, false))
            return false;
    }
    else
        ++ts->commit_revision;
    if (! usersRemoveUserByIdentifier(&ts->store.users, id))
    {
        LOGF("AuthenticationServer: committed retirement lost its indexed account");
        abortProgramNow(1);
    }
    return true;
}

void authenticationserverStoreWriteLock(authenticationserver_tstate_t *ts)
{
    if (ts->storage != NULL)
        mutexLock(&ts->storage->writer);
    rwlockWriteLock(&ts->state_lock);
    if (ts->storage != NULL)
        ts->storage->writer_owned = true;
}

bool authenticationserverStoreTryWriteLock(authenticationserver_tstate_t *ts)
{
    if (ts->storage != NULL && ! mutexTryLock(&ts->storage->writer))
        return false;
    if (! rwlockTryWriteLock(&ts->state_lock))
    {
        if (ts->storage != NULL)
            mutexUnlock(&ts->storage->writer);
        return false;
    }
    if (ts->storage != NULL)
        ts->storage->writer_owned = true;
    return true;
}

void authenticationserverStoreWriteUnlock(authenticationserver_tstate_t *ts)
{
    if (ts->storage != NULL)
        ts->storage->writer_owned = false;
    rwlockWriteUnlock(&ts->state_lock);
    if (ts->storage != NULL)
        mutexUnlock(&ts->storage->writer);
}
