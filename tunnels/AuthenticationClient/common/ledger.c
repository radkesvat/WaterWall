#include "ledger.h"

#include "loggers/network_logger.h"

/* There are three disjoint sets of increments. Traffic workers append to
 * runtime.unsent, the owner coalesces those into slot->owed, and one frozen
 * attempt owns slot->pending. Never infer debt from a saturated display. */
static uint64_t ledgerSum(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static user_ud_t ledgerAdd(user_ud_t a, user_ud_t b)
{
    return (user_ud_t) {.u = ledgerSum(a.u, b.u), .d = ledgerSum(a.d, b.d)};
}

ledger_slot_t *authenticationclientLedgerSlot(authenticationclient_tstate_t *ts, uint64_t id, uint64_t membership)
{
    authenticationclient_ledger_t *ledger = ts->ledger;
    ledger_slot_t                 *slot   = ledgerLookup(ledger, id, membership);
    if (slot != NULL)
        return slot;
    if ((size_t) ledger_map_t_size(&ledger->slots) >= ledger->max_slots)
        return NULL;
    slot      = memoryCalloc(1, sizeof(*slot));
    slot->key = (user_activity_key_t) {id, membership};
    if (UNLIKELY(! ledger_map_t_insert(&ledger->slots, slot->key, slot).inserted))
    {
        LOGF("AuthenticationClient: could not insert a reserved accounting record");
        abortProgramNow(1);
    }
    return slot;
}

static void ledgerChanged(authenticationclient_ledger_t *ledger, ledger_slot_t *slot)
{
    if (slot->changed)
        return;
    slot->changed      = true;
    slot->next_changed = ledger->changed;
    ledger->changed    = slot;
    ++ledger->changed_count;
}

/* Once queued, an account keeps its place even when it receives more
 * traffic. An ordinal bound makes each reporting pass finite. */
static void ledgerReady(authenticationclient_ledger_t *ledger, ledger_slot_t *slot)
{
    if (slot->ordinal != 0 || slot->detached || slot->report_ms == 0)
        return;
    if (UNLIKELY(ledger->ordinal == UINT64_MAX))
    {
        LOGF("AuthenticationClient: exhausted accounting queue positions");
        abortProgramNow(1);
    }
    slot->ordinal  = ++ledger->ordinal;
    slot->previous = ledger->tail;
    if (ledger->tail != NULL)
        ledger->tail->next = slot;
    else
        ledger->head = slot;
    ledger->tail = slot;
    ++ledger->ready_count;
}

static void ledgerUnqueue(authenticationclient_ledger_t *ledger, ledger_slot_t *slot)
{
    if (slot->ordinal == 0)
        return;
    if (slot->previous != NULL)
        slot->previous->next = slot->next;
    else
        ledger->head = slot->next;
    if (slot->next != NULL)
        slot->next->previous = slot->previous;
    else
        ledger->tail = slot->previous;
    slot->previous = slot->next = NULL;
    slot->ordinal               = 0;
    --ledger->ready_count;
}

static void ledgerDetach(authenticationclient_tstate_t *ts, ledger_slot_t *slot)
{
    if (slot->detached)
    {
        if (slot->report_ms == 0 || slot->remainder_u || slot->remainder_d)
        {
            slot->remainder_u = slot->remainder_d = 0;
            ledgerChanged(ts->ledger, slot);
        }
        return;
    }
    ledgerUnqueue(ts->ledger, slot);
    slot->detached = true;
    if (slot->report_ms != 0)
        ++ts->orphan_debt_count;
    slot->remainder_u = slot->remainder_d = 0;
    ledgerChanged(ts->ledger, slot);
}

/* users_lock is exclusive. No data worker can take a charge while its
 * marker and increments move together. The journal and JSON run after unlock. */
static void ledgerCollectUser(authenticationclient_tstate_t *ts, user_t *user)
{
    ledger_slot_t *slot = ledgerLookup(ts->ledger, user->id, user->membership);
    assert(slot != NULL);
    rwlockReadLock(&user->lock);
    rwlockWriteLock(&user->stats_lock);
    const user_ud_t delta     = user->runtime.unsent;
    user->runtime.unsent      = (user_ud_t) {0};
    const uint64_t report     = user->client_time.first_report_ms;
    slot->observation_pending = user->client_time.observed && ! user->client_time.observation_acked;
    const bool     observe    = slot->observation_pending && slot->pending == NULL;
    const uint32_t u = user->runtime.traffic_remainder_u, d = user->runtime.traffic_remainder_d;
    rwlockWriteUnlock(&user->stats_lock);
    rwlockReadUnlock(&user->lock);
    if (delta.u != 0 || delta.d != 0 || observe)
    {
        assert(report != 0);
        slot->owed = ledgerAdd(slot->owed, delta);
        if (slot->report_ms == 0 && slot->detached)
            ++ts->orphan_debt_count;
        slot->report_ms = report;
        ledgerReady(ts->ledger, slot);
    }
    else if (u == slot->remainder_u && d == slot->remainder_d)
        return;
    slot->remainder_u = u;
    slot->remainder_d = d;
    ledgerChanged(ts->ledger, slot);
}

void authenticationclientLedgerCollectLocked(authenticationclient_tstate_t *ts)
{
    if (! ts->users_loaded)
        return;
    user_activity_key_t keys[256];
    size_t              count;
    do
    {
        count = userActivityTakeDirty(ts->activity, keys, ARRAY_SIZE(keys));
        for (size_t i = 0; i < count; ++i)
        {
            user_t *user = usersLookupByIdentifier(ts->users, keys[i].id);
            if (user != NULL && user->membership == keys[i].membership)
                ledgerCollectUser(ts, user);
        }
    } while (count == ARRAY_SIZE(keys));
}

/* Pure RAM clients have no journal timer to collect settled tombstones.
 * Reclaim them before checking capacity for the next publication. */
static void ledgerPruneVolatile(authenticationclient_tstate_t *ts)
{
    if (ts->ledger->journal == NULL && ts->ledger->changed != NULL)
        discard authenticationclientLedgerCommit(ts, NULL);
}

/* A publication reserves room for every active membership. Afterwards the
 * packet and dirty-capture paths cannot fail for lack of ledger space. */
bool authenticationclientLedgerPrepareLocked(authenticationclient_tstate_t *ts, users_t *dest)
{
    ledgerPruneVolatile(ts);
    authenticationclient_ledger_t *ledger   = ts->ledger;
    size_t                         required = (size_t) ledger_map_t_size(&ledger->slots);
    for (size_t i = 0; i < usersCount(dest); ++i)
    {
        const user_t *user = usersGetAt(dest, i);
        if (user->membership == 0 ||
            (ledgerLookup(ledger, user->id, user->membership) == NULL && ++required > ledger->max_slots))
            return false;
    }
    authenticationclientLedgerCollectLocked(ts);
    c_foreach(it, ledger_map_t, ledger->slots)
    {
        ledger_slot_t *slot = it.ref->second;
        const user_t  *next = usersLookupByIdentifier(dest, slot->key.id);
        if (next == NULL || next->membership != slot->key.membership)
            ledgerDetach(ts, slot);
    }
    return true;
}

bool authenticationclientLedgerPrepareUserLocked(authenticationclient_tstate_t *ts, user_t *old, user_t *replacement)
{
    ledgerPruneVolatile(ts);
    authenticationclient_ledger_t *ledger = ts->ledger;
    if (replacement != NULL &&
        (replacement->membership == 0 || (ledgerLookup(ledger, replacement->id, replacement->membership) == NULL &&
                                          (size_t) ledger_map_t_size(&ledger->slots) >= ledger->max_slots)))
        return false;
    if (old != NULL && (replacement == NULL || replacement->membership != old->membership))
    {
        ledgerCollectUser(ts, old);
        ledgerDetach(ts, ledgerLookup(ledger, old->id, old->membership));
    }
    return true;
}

static user_ud_t ledgerOutstanding(const ledger_slot_t *slot, user_ud_t recent, bool include_pending)
{
    user_ud_t total = ledgerAdd(slot->owed, recent);
    return include_pending && slot->pending != NULL ? ledgerAdd(total, slot->pending->delta) : total;
}

void authenticationclientLedgerRebaseLocked(authenticationclient_tstate_t *ts, user_t *user, uint64_t cut,
                                            uint64_t balance_revision, uint64_t accounting_ms, uint64_t received_ms)
{
    ledger_slot_t *slot = authenticationclientLedgerSlot(ts, user->id, user->membership);
    if (UNLIKELY(slot == NULL))
    {
        LOGF("AuthenticationClient: published membership without reserved ledger capacity");
        abortProgramNow(1);
    }
    /* A verified rejection can arrive before an older queued policy
     * replacement. Only a fresh identity can undo that retirement. */
    if (slot->detached && ! user->runtime.accounting_detached)
    {
        slot->detached = false;
        if (slot->report_ms != 0)
            --ts->orphan_debt_count;
        ledgerReady(ts->ledger, slot);
    }
    user->runtime.balance_revision = max(user->runtime.balance_revision, balance_revision);
    const user_ud_t outstanding    = ledgerOutstanding(slot, user->runtime.unsent, cut < ts->next_batch_sequence);
    userAddTraffic(user, outstanding.u, outstanding.d);
    /* Only a cold process has no runtime to migrate. Never restore a
     * previous process's monotonic clock into this process. */
    if (! user->client_time.observed)
    {
        user->runtime.traffic_remainder_u = slot->remainder_u;
        user->runtime.traffic_remainder_d = slot->remainder_d;
        if (slot->report_ms != 0)
        {
            const uint64_t age = authenticationclientCounterDelta(accounting_ms, slot->report_ms);
            userRestoreClientObservation(user, slot->report_ms, received_ms, age, received_ms, true);
            if (! slot->observation_pending)
                userAcknowledgeObservation(user, slot->report_ms);
        }
    }
}

static void ledgerBeginPass(authenticationclient_tstate_t *ts)
{
    rwlockWriteLock(&ts->users_lock);
    authenticationclientLedgerCollectLocked(ts);
    ts->push_after_id = ts->ledger->tail != NULL ? ts->ledger->tail->ordinal : 0;
    rwlockWriteUnlock(&ts->users_lock);
}

bool authenticationclientLedgerBatch(authenticationclient_tstate_t *ts)
{
    authenticationclient_ledger_t *ledger = ts->ledger;
    if (ts->push_after_id == 0)
        ledgerBeginPass(ts);
    if (ledger->head == NULL || ledger->head->ordinal > ts->push_after_id)
    {
        ts->push_after_id = 0;
        return false;
    }
    const size_t limit = min(ledger->ready_count, (size_t) kAuthenticationClientMaxBatchEntries);
    authenticationclient_accounting_entry_t *entries = memoryAllocate(limit * sizeof(*entries));
    cJSON                                   *root = cJSON_CreateObject(), *users = cJSON_CreateArray();
    discard                                  cJSON_AddStringToObject(root, "epoch", ts->accounting_epoch);
    discard                                  jsonAddUint64ToObject(root, "sequence", ts->next_batch_sequence);
    discard                                  cJSON_AddItemToObject(root, "users", users);
    size_t                                   count = 0;
    for (ledger_slot_t *slot = ledger->head; slot != NULL && count < limit && slot->ordinal <= ts->push_after_id;
         slot                = slot->next)
    {
        entries[count++] = (authenticationclient_accounting_entry_t) {.id                = slot->key.id,
                                                                      .membership        = slot->key.membership,
                                                                      .delta             = slot->owed,
                                                                      .first_usage_at_ms = slot->report_ms};
        cJSON  *row      = cJSON_CreateObject();
        discard jsonAddUint64ToObject(row, "id", slot->key.id);
        discard jsonAddUint64ToObject(row, "membership", slot->key.membership);
        discard jsonAddUint64ToObject(row, "up", slot->owed.u);
        discard jsonAddUint64ToObject(row, "down", slot->owed.d);
        discard jsonAddUint64ToObject(row, "first-usage-at-ms", slot->report_ms);
        discard cJSON_AddItemToArray(users, row);
    }
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    /* Five unsigned scalars and fixed field names fit even at maximum width. */
    if (text == NULL || strlen(text) > kAuthenticationClientMaxMessagePayload - kAuthenticationClientRequestHeaderSize)
    {
        cJSON_free(text);
        memoryFree(entries);
        return false;
    }
    for (size_t i = 0; i < count; ++i)
    {
        ledger_slot_t *slot = ledger->head;
        ledgerUnqueue(ledger, slot);
        slot->pending   = &entries[i];
        slot->owed      = (user_ud_t) {0};
        slot->report_ms = 0;
        ledgerChanged(ledger, slot);
    }
    if (ledger->head == NULL || ledger->head->ordinal > ts->push_after_id)
        ts->push_after_id = 0;
    ts->pending_entries       = entries;
    ts->pending_entries_count = count;
    ts->pending_batch         = text;
    ts->pending_batch_length  = (uint32_t) strlen(text);
    return authenticationclientLedgerCommit(ts, NULL);
}

/* A replay for a retired membership proves acceptance but cannot
 * carry a replacement balance for its successor. Preserve sent order. */
typedef struct ledger_balance_s
{
    user_ud_t traffic;
    bool      present;
} ledger_balance_t;

static bool ledgerDecimal(const cJSON *root, const char *name, uint64_t *value)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, name);
    if (! cJSON_IsString(item) || ! getUint64FromJson(value, item))
        return false;
    const char *text = item->valuestring;
    return (text[0] != '0' || text[1] == '\0') && text[strspn(text, "0123456789")] == '\0';
}

static bool ledgerParseBalances(authenticationclient_tstate_t *ts, const cJSON *json, uint64_t *revision,
                                ledger_balance_t *balances)
{
    const cJSON *users = cJSON_GetObjectItemCaseSensitive(json, "users");
    if (cJSON_GetArraySize(json) != 5 || ! ledgerDecimal(json, "balance-revision", revision) ||
        ! cJSON_IsArray(users) || (size_t) cJSON_GetArraySize(users) != ts->pending_entries_count)
        return false;
    size_t i = 0;
    for (const cJSON *row = users->child; row != NULL; row = row->next, ++i)
    {
        const authenticationclient_accounting_entry_t *sent = &ts->pending_entries[i];
        uint64_t                                       id, membership;
        if (! cJSON_IsObject(row) || ! ledgerDecimal(row, "id", &id) || id != sent->id ||
            ! ledgerDecimal(row, "membership", &membership) || membership != sent->membership)
            return false;
        balances[i].present = cJSON_GetArraySize(row) != 2;
        if (balances[i].present &&
            (cJSON_GetArraySize(row) != 4 || ! ledgerDecimal(row, "up", &balances[i].traffic.u) ||
             ! ledgerDecimal(row, "down", &balances[i].traffic.d)))
            return false;
    }
    return true;
}

bool authenticationclientLedgerAcknowledge(authenticationclient_tstate_t *ts, const cJSON *json, const uint8_t *digest)
{
    uint64_t          revision;
    ledger_balance_t *balances = memoryAllocate(ts->pending_entries_count * sizeof(*balances));
    if (! ledgerParseBalances(ts, json, &revision, balances))
    {
        memoryFree(balances);
        return false;
    }
    /* A first-use confirmation may arrive after the next increment was
     * journaled. Retire only the observation flag in that newer slot. */
    for (size_t i = 0; i < ts->pending_entries_count; ++i)
    {
        const authenticationclient_accounting_entry_t *sent = &ts->pending_entries[i];
        ledger_slot_t                                 *slot = ledgerLookup(ts->ledger, sent->id, sent->membership);
        assert(slot != NULL && slot->pending == sent);
        if (slot->observation_pending)
            ledgerChanged(ts->ledger, slot);
    }
    if (! authenticationclientLedgerCommit(ts, digest))
    {
        memoryFree(balances);
        return false;
    }
    rwlockWriteLock(&ts->users_lock);
    for (size_t i = 0; i < ts->pending_entries_count; ++i)
    {
        const authenticationclient_accounting_entry_t *sent = &ts->pending_entries[i];
        ledger_slot_t                                 *slot = ledgerLookup(ts->ledger, sent->id, sent->membership);
        assert(slot != NULL && slot->pending == sent);
        slot->pending             = NULL;
        slot->observation_pending = false;
        user_t *user              = usersLookupByIdentifier(ts->users, sent->id);
        if (user == NULL || user->membership != sent->membership)
        {
            ledgerChanged(ts->ledger, slot);
            continue;
        }
        userAcknowledgeObservation(user, sent->first_usage_at_ms);
        if (! balances[i].present)
        {
            user->runtime.accounting_detached = true;
            ledgerDetach(ts, slot);
            continue;
        }
        /* A later reset or policy event already supplied a newer balance. */
        if (revision < user->runtime.balance_revision)
            continue;
        user->runtime.balance_revision = revision;
        user_t *base                   = usersLookupByIdentifier(ts->sync_baseline_users, sent->id);
        assert(base != NULL && base->membership == sent->membership);
        rwlockWriteLock(&base->stats_lock);
        base->stats.traffic = balances[i].traffic;
        rwlockWriteUnlock(&base->stats_lock);
        rwlockWriteLock(&user->stats_lock);
        user->stats.traffic = ledgerAdd(balances[i].traffic, ledgerOutstanding(slot, user->runtime.unsent, false));
        rwlockWriteUnlock(&user->stats_lock);
    }
    rwlockWriteUnlock(&ts->users_lock);
    memoryFree(balances);
    return true;
}

static int ledgerCompareId(const void *a, const void *b)
{
    const uint64_t left = *(const uint64_t *) a, right = *(const uint64_t *) b;
    return (left > right) - (left < right);
}

/* Bound the no-commit proof to O(batch size * log(batch size)) work and
 * finish all parsing before taking the shared table lock. */
static bool ledgerMissingIds(authenticationclient_tstate_t *ts, const cJSON *missing, bool *rejected)
{
    const size_t count = (size_t) cJSON_GetArraySize(missing);
    uint64_t    *ids   = memoryAllocate(count * sizeof(*ids));
    size_t       i     = 0;
    for (const cJSON *item = missing->child; item != NULL; item = item->next, ++i)
        if (! cJSON_IsString(item) || ! getUint64FromJson(&ids[i], item) || ids[i] == 0)
        {
            memoryFree(ids);
            return false;
        }
    qsort(ids, count, sizeof(*ids), ledgerCompareId);
    size_t found = 0;
    for (i = 0; i < ts->pending_entries_count; ++i)
    {
        rejected[i] = bsearch(&ts->pending_entries[i].id, ids, count, sizeof(*ids), ledgerCompareId) != NULL;
        found += rejected[i];
    }
    memoryFree(ids);
    /* Pending IDs are unique. A duplicate or unknown proof ID necessarily
     * reduces the number of matches. */
    return found == count;
}

bool authenticationclientLedgerReject(authenticationclient_tstate_t *ts, const cJSON *missing)
{
    bool rejected[kAuthenticationClientMaxBatchEntries];
    if (! ledgerMissingIds(ts, missing, rejected))
        return false;
    /* The caller has proved that the exact attempt was rejected. Restore
     * those amounts to their original slots before releasing the attempt.
     * Failure to flush blocks any new attempt until the next journal tick.
     * A crash before that tick replays the old, still uncommitted attempt. */
    rwlockWriteLock(&ts->users_lock);
    for (size_t i = 0; i < ts->pending_entries_count; ++i)
    {
        const authenticationclient_accounting_entry_t *sent = &ts->pending_entries[i];
        ledger_slot_t                                 *slot = ledgerLookup(ts->ledger, sent->id, sent->membership);
        assert(slot != NULL && slot->pending == sent);
        slot->pending = NULL;
        slot->owed    = ledgerAdd(slot->owed, sent->delta);
        if (slot->detached && slot->report_ms == 0)
            ++ts->orphan_debt_count;
        slot->report_ms = sent->first_usage_at_ms;
        ledgerChanged(ts->ledger, slot);
        ledgerReady(ts->ledger, slot);
        if (rejected[i])
        {
            ledgerDetach(ts, slot);
            user_t *user = usersLookupByIdentifier(ts->users, sent->id);
            if (user != NULL && user->membership == sent->membership)
                user->runtime.accounting_detached = true;
        }
    }
    rwlockWriteUnlock(&ts->users_lock);
    memoryFree(ts->pending_entries);
    ts->pending_entries       = NULL;
    ts->pending_entries_count = 0;
    cJSON_free(ts->pending_batch);
    ts->pending_batch        = NULL;
    ts->pending_batch_length = 0;
    ts->push_after_id        = 0;
    discard authenticationclientLedgerCommit(ts, NULL);
    mutexLock(&ts->control_mutex);
    ts->push_requested            = true;
    ts->stats_push_refused        = false;
    ts->stats_retry_not_before_ms = 0;
    mutexUnlock(&ts->control_mutex);
    return true;
}

void authenticationclientLedgerStatus(authenticationclient_tstate_t *ts, authenticationclient_status_t *out)
{
    const authenticationclient_ledger_t *ledger = ts->ledger;
    if (ledger == NULL)
        return;
    out->journal_enabled      = ledger->journal != NULL;
    out->journal_failed       = ts->journal_failed;
    out->journal_failures     = ledger->failures;
    out->journal_flush_valid  = ledger->flush_valid;
    uint64_t now              = authenticationclientLocalTimeMS();
    out->journal_flush_age_ms = now > ledger->flush_ms ? now - ledger->flush_ms : 0;
    if (ts->distributed)
        out->retained_catchup_slots = ledger->ready_count + ts->orphan_debt_count;
}

bool authenticationclientLedgerSampleLocked(authenticationclient_tstate_t *ts, uint64_t deadline_ms,
                                            authenticationclient_status_t *out)
{
    if (ts->ledger == NULL)
        return false;
    size_t count = 0;
    c_foreach(it, ledger_map_t, ts->ledger->slots)
    {
        if ((count++ & 127U) == 0 && deadline_ms != 0 && authenticationclientLocalTimeMS() >= deadline_ms)
            return false;
        const ledger_slot_t *slot        = it.ref->second;
        user_t              *user        = usersLookupByIdentifier(ts->users, slot->key.id);
        user_ud_t            recent      = {0};
        bool                 observation = slot->observation_pending;
        if (user != NULL && user->membership == slot->key.membership)
        {
            rwlockReadLock(&user->lock);
            rwlockReadLock(&user->stats_lock);
            recent      = user->runtime.unsent;
            observation = user->client_time.observed && ! user->client_time.observation_acked;
            rwlockReadUnlock(&user->stats_lock);
            rwlockReadUnlock(&user->lock);
        }
        const user_ud_t owed                       = ledgerOutstanding(slot, recent, true);
        out->locally_unacknowledged_upload_bytes   = ledgerSum(out->locally_unacknowledged_upload_bytes, owed.u);
        out->locally_unacknowledged_download_bytes = ledgerSum(out->locally_unacknowledged_download_bytes, owed.d);
        out->usage_user_count += owed.u != 0 || owed.d != 0;
        out->first_use_observation_count += observation;
    }
    out->accounting_lower_bound = out->locally_unacknowledged_upload_bytes == UINT64_MAX ||
                                  out->locally_unacknowledged_download_bytes == UINT64_MAX;
    return deadline_ms == 0 || authenticationclientLocalTimeMS() < deadline_ms;
}
