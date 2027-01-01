/* CTest: waterwall.authenticationclient_ledger_unit
 * Local storage and arithmetic use no wall-clock deadlines or sockets. A child
 * exits without teardown after each journal transition. The parent reopens
 * through the production constructor and checks an independently known debt. */
#include "api/node_api.h"
#include "common/ledger.h"
#include "fixtures/user_runtime.h"
#include "loggers/network_logger.h"
#include "test_assert.h"

#include <sys/wait.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static bool fail_sync;
int         __real_fsync(int fd);
int         __wrap_fsync(int fd);
int         __wrap_fsync(int fd)
{
    if (fail_sync)
    {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

static bool fail_append;
bool        __real_authenticationJournalAppend(authentication_journal_t *journal, const uint8_t *record, size_t length);
bool        __wrap_authenticationJournalAppend(authentication_journal_t *journal, const uint8_t *record, size_t length);
bool        __wrap_authenticationJournalAppend(authentication_journal_t *journal, const uint8_t *record, size_t length)
{
    return ! fail_append && __real_authenticationJournalAppend(journal, record, length);
}

static tunnel_t *openClient(const char *producer, const char *path)
{
    static char   name[] = "accounting", next[] = "transport";
    static node_t node     = {.name = name, .next = next};
    cJSON        *settings = cJSON_CreateObject();
    discard       cJSON_AddStringToObject(settings, "name", producer);
    discard       cJSON_AddStringToObject(settings, "secret", "fixture");
    if (path != NULL)
        discard cJSON_AddStringToObject(settings, "journal-path", path);
    node.node_settings_json = settings;
    tunnel_t *client        = authenticationclientTunnelCreate(&node);
    node.node_settings_json = NULL;
    cJSON_Delete(settings);
    return client;
}

static tunnel_t *resume(const char *path)
{
    tunnel_t *client = openClient("edge", path);
    require(client != NULL, "could not open producer journal");
    authenticationclient_tstate_t *ts = tunnelGetState(client);
    ts->started                       = true;
    if (ts->accounting_epoch[0] == '\0')
    {
        memorySet(ts->accounting_epoch, 'a', 64);
        memorySet(ts->lineage, 'b', 32);
        ts->next_batch_sequence = 1;
    }
    require(authenticationclientLedgerSession(ts), "session continuity check failed");
    return client;
}

static user_t *install(authenticationclient_tstate_t *ts, uint64_t membership, uint64_t balance)
{
    user_t row;
    require(userCreate(&row, "fixture-account"), "could not construct account");
    userSetId(&row, 42);
    row.membership = membership;
    userAddTraffic(&row, balance, 0);
    require(usersAddUser(ts->users, &row), "could not index account");
    userDestroy(&row);
    ts->sync_baseline_users = memoryAllocateAligned(sizeof(users_t), 32);
    require(usersCreate(ts->sync_baseline_users) && usersCopy(ts->sync_baseline_users, ts->users),
            "baseline copy failed");
    user_t *user = usersLookupByIdentifier(ts->users, 42);
    rwlockWriteLock(&ts->users_lock);
    require(authenticationclientTrackInitialize(ts) && authenticationclientLedgerPrepareLocked(ts, ts->users),
            "ledger reservation failed");
    authenticationclientLedgerRebaseLocked(ts, user, ts->last_ack_sequence, 1, 100, authenticationclientLocalTimeMS());
    userInstallClientClock(user, 100, 100, authenticationclientLocalTimeMS());
    authenticationclientTrackTableLocked(ts);
    ts->users_loaded = ts->clock_loaded = true;
    rwlockWriteUnlock(&ts->users_lock);
    return user;
}

static void charge(user_t *user, uint64_t upload)
{
    discard userAccountTrafficScaled(user, upload, 0, 1000, authenticationclientLocalTimeMS(), NULL);
}

/* Only the destructor can capture these charges. No timer or report runs. */
static void checkFinalFlush(const char *path)
{
    tunnel_t *client = resume(path);
    charge(install(tunnelGetState(client), 7, 100), 3);
    client->onDestroy(client, wwLifecycleStartupRollback());

    client       = resume(path);
    user_t *user = install(tunnelGetState(client), 7, 100);
    require(user->stats.traffic.u == 100, "startup rollback flushed uncommitted usage");
    charge(user, 7);
    client->onDestroy(client, wwLifecycleProcessShutdown());

    client = resume(path);
    user   = install(tunnelGetState(client), 7, 100);
    require(user->stats.traffic.u == 107, "process shutdown lost the last local usage");
    client->onDestroy(client, wwLifecycleStartupRollback());
}

static void persistNewer(authenticationclient_tstate_t *ts)
{
    rwlockWriteLock(&ts->users_lock);
    authenticationclientLedgerCollectLocked(ts);
    rwlockWriteUnlock(&ts->users_lock);
    require(authenticationclientLedgerCommit(ts, NULL), "unsent transaction failed");
}

static bool acknowledge(tunnel_t *client, uint64_t membership, uint64_t balance, uint64_t revision)
{
    authenticationclient_tstate_t *ts = tunnelGetState(client);
    sha256_hash_t                  hash;
    require(wCryptoSHA256(&hash, (const uint8_t *) ts->pending_batch, ts->pending_batch_length) == kWCryptoOk,
            "could not hash original attempt");
    char digest[65] = {0}, json[512];
    asciiHexEncodeBytesLower(hash.bytes, sizeof(hash.bytes), (uint8_t *) digest);
    int n =
        snprintf(json,
                 sizeof(json),
                 "{\"epoch\":\"%s\",\"sequence\":\"%" PRIu64 "\",\"digest\":\"%s\",\"balance-revision\":\"%" PRIu64
                 "\",\"users\":[{\"id\":\"42\",\"membership\":\"%" PRIu64 "\",\"up\":\"%" PRIu64 "\",\"down\":\"0\"}]}",
                 ts->accounting_epoch,
                 ts->next_batch_sequence,
                 digest,
                 revision,
                 membership,
                 balance);
    require(n > 0 && (size_t) n < sizeof(json), "acknowledgement overflow");
    return authenticationclientAcknowledgeUsageBatch(client, (const uint8_t *) json, (uint32_t) n);
}

static void runChild(const char *path, unsigned step, int output, const sha256_hash_t *expected)
{
    tunnel_t                      *client = resume(path);
    authenticationclient_tstate_t *ts     = tunnelGetState(client);
    if (step == 0)
    {
        user_t *user = install(ts, 7, 100);
        charge(user, 10);
        persistNewer(ts);
    }
    else if (step == 1)
    {
        require(ts->pending_batch == NULL, "unsent charge became an attempt");
        user_t *user = install(ts, 7, 100);
        require(user->stats.traffic.u == 110, "recovery lost unsent charge");
        require(authenticationclientLedgerBatch(ts) && ts->pending_entries_count == 1 &&
                    ts->pending_entries[0].delta.u == 10,
                "first attempt lost recovered charge");
        sha256_hash_t digest;
        require(wCryptoSHA256(&digest, (const uint8_t *) ts->pending_batch, ts->pending_batch_length) == kWCryptoOk &&
                    write(output, digest.bytes, sizeof(digest.bytes)) == sizeof(digest.bytes),
                "failed to retain original digest");
        charge(user, 3);
        persistNewer(ts);
    }
    else
    {
        require(ts->pending_batch != NULL && ts->pending_entries_count == 1 && ts->pending_entries[0].delta.u == 10 &&
                    ts->pending_entries[0].membership == 7 && ts->next_batch_sequence == 1,
                "later traffic leaked into a retained attempt");
        sha256_hash_t digest;
        require(wCryptoSHA256(&digest, (const uint8_t *) ts->pending_batch, ts->pending_batch_length) == kWCryptoOk &&
                    memoryEqual(digest.bytes, expected->bytes, sizeof(digest.bytes)),
                "recovery changed the exact request bytes");
        require(! acknowledge(client, 8, 117, 2) && ts->pending_batch != NULL, "foreign membership settled an attempt");
        if (step == 2)
        {
            fail_append = true;
            require(! acknowledge(client, 7, 117, 2) && ts->pending_batch != NULL && ts->last_ack_sequence == 0,
                    "failed checkpoint commit released retry storage");
        }
        else
            require(acknowledge(client, 7, 117, 2), "cold replay did not settle");
    }
    _Exit(0);
}

static void restartAndReset(const char *path)
{
    int           fds[2];
    sha256_hash_t digest = {0};
    require(pipe(fds) == 0, "digest pipe failed");
    for (unsigned step = 0; step < 4; ++step)
    {
        pid_t child = fork();
        require(child >= 0, "fork failed");
        if (child == 0)
            runChild(path, step, fds[1], &digest);
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "producer failed before simulated crash");
        if (step == 1)
        {
            require(close(fds[1]) == 0 && read(fds[0], digest.bytes, sizeof(digest.bytes)) == sizeof(digest.bytes) &&
                        close(fds[0]) == 0,
                    "digest transfer failed");
        }
    }
    require(openClient("other", path) == NULL, "unrelated producer recovered usage journal");
    tunnel_t                      *client = resume(path);
    authenticationclient_tstate_t *ts     = tunnelGetState(client);
    require(ts->pending_batch == NULL && ts->last_ack_sequence == 1 && ts->next_batch_sequence == 2,
            "restart failed to retire and advance atomically");
    user_t *user = install(ts, 7, 117);
    require(user->stats.traffic.u == 120 && user->client_time.observed && user->client_time.observation_acked,
            "newer debt or acknowledged first-use evidence did not survive replay");
    fail_sync = true;
    require(! authenticationclientLedgerBatch(ts) && ts->journal_failed && ts->pending_batch != NULL &&
                ! authenticationclientCanAuthenticate(client),
            "failed commit did not suspend admission and transmission");
    require(authenticationJournalRequiresReplacement(ts->ledger->journal),
            "indeterminate rollback allowed incremental appends");
    charge(user, 4);
    rwlockWriteLock(&ts->users_lock);
    authenticationclientLedgerCollectLocked(ts);
    rwlockWriteUnlock(&ts->users_lock);
    require(! authenticationclientLedgerCommit(ts, NULL) && ts->journal_failed &&
                ! authenticationclientCanAuthenticate(client),
            "failed replacement reopened admission");
    fail_sync = false;
    require(authenticationclientLedgerCommit(ts, NULL) && ! ts->journal_failed &&
                authenticationclientCanAuthenticate(client),
            "journal retry did not restore admission");
    require(ts->pending_entries[0].delta.u == 3, "new attempt reported accepted usage again");
    authenticationclientTunnelDestroy(client, wwLifecycleStartupRollback());
    client = resume(path);
    ts     = tunnelGetState(client);
    user   = install(ts, 7, 117);
    require(ts->pending_batch && ts->pending_entries[0].delta.u == 3 && user->stats.traffic.u == 124,
            "replacement lost the original attempt or subsequent offline traffic");
    /* A reset with the accepted cut arrives before the older ACK. */
    user->stats.traffic.u = 0;
    authenticationclientLedgerRebaseLocked(ts, user, 2, 4, 100, authenticationclientLocalTimeMS());
    require(user->stats.traffic.u == 4, "reset counted an accepted attempt again");
    require(acknowledge(client, 7, 120, 3) && user->stats.traffic.u == 4 && ! ts->pull_requested,
            "late acknowledgement undid reset or forced an image");
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries[0].delta.u == 4, "reset lost newer charge");
    charge(user, 5);
    require(acknowledge(client, 7, UINT64_MAX, 5) && user->stats.traffic.u == UINT64_MAX,
            "global balance did not saturate");
    charge(user, 6);
    user->stats.traffic.u = 0;
    authenticationclientLedgerRebaseLocked(ts, user, 3, 6, 100, authenticationclientLocalTimeMS());
    require(user->stats.traffic.u == 11, "saturation hid outstanding debt");
    ts->lineage[0] = 'c';
    require(! authenticationclientLedgerSession(ts), "different lineage silently acquired prior obligations");
    ts->lineage[0] = 'b';
    authenticationclientTunnelDestroy(client, wwLifecycleProcessShutdown());
}

static void replacement(const char *path)
{
    tunnel_t                      *client = resume(path);
    authenticationclient_tstate_t *ts     = tunnelGetState(client);
    user_t                        *user   = install(ts, 8, 0);
    require(ts->orphan_debt_count == 1 && user->stats.traffic.u == 0 && ! authenticationclientLedgerBatch(ts),
            "new buyer inherited prior debt");
    discard userAccountTrafficScaled(user, 1, 0, 500, authenticationclientLocalTimeMS(), NULL);
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries[0].membership == 8 &&
                ts->pending_entries[0].delta.u == 0 && ts->pending_entries[0].first_usage_at_ms != 0,
            "fractional charge failed to record first use");
    authenticationclientTunnelDestroy(client, wwLifecycleStartupRollback());
    client = resume(path);
    ts     = tunnelGetState(client);
    require(acknowledge(client, 8, 0, 7), "cold zero-charge observation acknowledgement failed");
    /* An independent flush between cold replay and initial image must retain
     * the fractional carry despite the lack of an installed account. */
    persistNewer(ts);
    user = install(ts, 8, 0);
    require(user->runtime.traffic_remainder_u == 500, "cold replay dropped the uncharged fraction");
    authenticationclientTunnelDestroy(client, wwLifecycleProcessShutdown());
    client = resume(path);
    ts     = tunnelGetState(client);
    user   = install(ts, 8, 0);
    discard userAccountTrafficScaled(user, 1, 0, 500, authenticationclientLocalTimeMS(), NULL);
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries[0].delta.u == 1,
            "restart lost uncharged multiplier remainder");
    authenticationclient_status_t status = {0};
    require(authenticationclientLedgerSampleLocked(ts, 0, &status) &&
                status.locally_unacknowledged_upload_bytes == 12 && status.usage_user_count == 2,
            "diagnostics merged or dropped old membership");
    authenticationclientTunnelDestroy(client, wwLifecycleStartupRollback());
}

static char *batchReply(authenticationclient_tstate_t *ts, const char *missing)
{
    char          digest[65] = {0}, checkpoint[65] = {0};
    sha256_hash_t hash;
    require(wCryptoSHA256(&hash, (const uint8_t *) ts->pending_batch, ts->pending_batch_length) == kWCryptoOk,
            "fixture digest failed");
    asciiHexEncodeBytesLower(hash.bytes, sizeof(hash.bytes), (uint8_t *) digest);
    asciiHexEncodeBytesLower(ts->last_ack_digest, sizeof(ts->last_ack_digest), (uint8_t *) checkpoint);
    const size_t size = 1024 + ts->pending_entries_count * 128;
    char        *text = memoryAllocate(size);
    if (missing != NULL)
    {
        int n = snprintf(text,
                         size,
                         "{\"epoch\":\"%s\",\"sequence\":\"%" PRIu64 "\",\"digest\":\"%s\","
                         "\"error\":\"usage-accounts-missing\",\"checkpoint-sequence\":\"%" PRIu64
                         "\",\"checkpoint-digest\":\"%s\",\"missing-ids\":[%s]}",
                         ts->accounting_epoch,
                         ts->next_batch_sequence,
                         digest,
                         ts->last_ack_sequence,
                         checkpoint,
                         missing);
        require(n > 0 && (size_t) n < size, "fixture rejection overflow");
        return text;
    }
    int n = snprintf(text,
                     size,
                     "{\"epoch\":\"%s\",\"sequence\":\"%" PRIu64
                     "\",\"digest\":\"%s\",\"balance-revision\":\"2\",\"users\":[",
                     ts->accounting_epoch,
                     ts->next_batch_sequence,
                     digest);
    require(n > 0 && (size_t) n < size, "fixture header overflow");
    size_t written = (size_t) n;
    for (size_t i = 0; i < ts->pending_entries_count; ++i)
    {
        const authenticationclient_accounting_entry_t *entry = &ts->pending_entries[i];
        n                                                    = snprintf(text + written,
                     size - written,
                     "%s{\"id\":\"%" PRIu64 "\",\"membership\":\"%" PRIu64 "\",\"up\":\"1\",\"down\":\"0\"}",
                     i == 0 ? "" : ",",
                     entry->id,
                     entry->membership);
        require(n > 0 && (size_t) n + 3 <= size - written, "fixture row overflow");
        written += (size_t) n;
    }
    memoryCopy(text + written, "]}", 3);
    return text;
}

static void fairness(void)
{
    testCaseSet("finite pass with busy prefix");
    tunnel_t                      *client = resume(NULL);
    authenticationclient_tstate_t *ts     = tunnelGetState(client);
    const size_t                   count  = kAuthenticationClientMaxBatchEntries + 1;
    for (size_t i = 1; i <= count; ++i)
    {
        char password[64];
        snprintf(password, sizeof(password), "synthetic-%zu", i);
        user_t row;
        require(userCreate(&row, password), "fixture user creation failed");
        userSetId(&row, i);
        row.membership = i;
        require(usersAddUser(ts->users, &row), "fixture indexing failed");
        userDestroy(&row);
    }
    ts->sync_baseline_users = memoryAllocateAligned(sizeof(users_t), 32);
    require(usersCreate(ts->sync_baseline_users) && usersCopy(ts->sync_baseline_users, ts->users),
            "baseline copy failed");
    require(authenticationclientTrackInitialize(ts) && authenticationclientLedgerPrepareLocked(ts, ts->users),
            "large ledger reservation failed");
    for (size_t i = 1; i <= count; ++i)
    {
        user_t        *user = usersLookupByIdentifier(ts->users, i);
        const uint64_t now  = authenticationclientLocalTimeMS();
        authenticationclientLedgerRebaseLocked(ts, user, 0, 1, 100, now);
        userInstallClientClock(user, 100, 100, now);
        userActivityAttach(ts->activity, user);
        charge(user, 1);
    }
    ts->users_loaded = ts->clock_loaded = true;
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries_count == count - 1 &&
                ts->pending_entries[0].id == 1 && ts->pending_entries[count - 2].id == count - 1,
            "first batch violated capacity or order");
    charge(usersLookupByIdentifier(ts->users, 1), 2);
    persistNewer(ts);
    char *reply = batchReply(ts, NULL);
    require(authenticationclientAcknowledgeUsageBatch(client, (const uint8_t *) reply, (uint32_t) strlen(reply)),
            "full-size ACK failed");
    memoryFree(reply);
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries_count == 1 && ts->pending_entries[0].id == count,
            "busy prefix overtook the captured suffix");
    reply = batchReply(ts, NULL);
    require(authenticationclientAcknowledgeUsageBatch(client, (const uint8_t *) reply, (uint32_t) strlen(reply)),
            "suffix ACK failed");
    memoryFree(reply);
    charge(usersLookupByIdentifier(ts->users, 2), 3);
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries_count == 2 && ts->pending_entries[0].id == 1 &&
                ts->pending_entries[0].delta.u == 2,
            "later charge vanished at ACK");
    reply = batchReply(ts, "\"1\",\"1\"");
    require(! authenticationclientRejectMissingBatch(client, (const uint8_t *) reply, (uint32_t) strlen(reply)) &&
                ts->pending_entries_count == 2,
            "duplicate missing ID consumed the attempt");
    memoryFree(reply);
    reply = batchReply(ts, "\"1\"");
    require(authenticationclientRejectMissingBatch(client, (const uint8_t *) reply, (uint32_t) strlen(reply)) &&
                ts->orphan_debt_count == 1 && authenticationclientIdDetachedLocked(ts, 1) && ts->pending_batch == NULL,
            "missing proof did not isolate the retired membership");
    memoryFree(reply);
    require(authenticationclientLedgerBatch(ts) && ts->pending_entries_count == 1 && ts->pending_entries[0].id == 2 &&
                ts->pending_entries[0].delta.u == 3 && ts->next_batch_sequence == 3,
            "verified rejection lost surviving entries or consumed a sequence");
    authenticationclientTunnelDestroy(client, wwLifecycleStartupRollback());
}

int main(void)
{
    testCaseSet("authentication client ledger");
    require(createNetworkLogger(NULL, false) != NULL && userTestRuntimeInitialize(), "fixture initialization failed");
    worker_t worker         = {.wid = 0};
    GSTATE.workers          = &worker;
    GSTATE.workers_count    = 1;
    GSTATE.flag_initialized = true;
    nodeApiRegistryInitialize();
    char directory[] = "/tmp/waterwall-client-ledger-XXXXXX";
    require(mkdtemp(directory) != NULL, "journal directory creation failed");
    char path[256], lock[272];
    snprintf(path, sizeof(path), "%s/client.wal", directory);
    snprintf(lock, sizeof(lock), "%s.lock", path);
    checkFinalFlush(path);
    require(unlink(path) == 0, "could not reset the journal for recovery cases");
    restartAndReset(path);
    replacement(path);
    fairness();
    require(unlink(path) == 0 && unlink(lock) == 0 && rmdir(directory) == 0, "journal cleanup failed");
    nodeApiRegistryDestroy();
    GSTATE.flag_initialized = false;
    GSTATE.workers          = NULL;
    GSTATE.workers_count    = 0;
    userTestRuntimeCleanup();
    networkloggerDestroy();
    return 0;
}
