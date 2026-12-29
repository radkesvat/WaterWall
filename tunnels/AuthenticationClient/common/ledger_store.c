#include "ledger.h"
#include "loggers/network_logger.h"

/* Each journal record is one atomic transition. The fixed prefix names the
 * configured producer, epoch, lineage and accepted checkpoint, then carries
 * the complete immutable attempt and replacements for changed unsent slots.
 * A zero-valued replacement erases that slot. No native layouts, monotonic
 * timestamps, connection gauges or credentials cross a process boundary. */
enum
{
    kLedgerProducer  = 4,
    kLedgerEpoch     = kLedgerProducer + SHA256_DIGEST_SIZE,
    kLedgerLineage   = kLedgerEpoch + 64,
    kLedgerSequence  = kLedgerLineage + 32,
    kLedgerDigest    = kLedgerSequence + 8,
    kLedgerBatch     = kLedgerDigest + SHA256_DIGEST_SIZE,
    kLedgerCount     = kLedgerBatch + 4,
    kLedgerHeader    = kLedgerCount + 4,
    kLedgerRow       = 48,
    kLedgerMaxSlots  = 500000,
    kLedgerCompactAt = kAuthenticationJournalSizeLimit / 2,
    kLedgerFlushMs   = 500
};

_Static_assert(kLedgerHeader + kLedgerMaxSlots * kLedgerRow + kAuthenticationClientMaxRequestData <
                   kAuthenticationJournalRecordLimit,
               "client journal record too large");

static void ledgerWriteSlot(uint8_t *row, const ledger_slot_t *slot, bool settling)
{
    PUT_BE64(row, slot->key.id);
    PUT_BE64(row + 8, slot->key.membership);
    PUT_BE64(row + 16, slot->owed.u);
    PUT_BE64(row + 24, slot->owed.d);
    PUT_BE64(row + 32, slot->report_ms);
    PUT_BE16(row + 40, (uint16_t) slot->remainder_u);
    PUT_BE16(row + 42, (uint16_t) slot->remainder_d);
    PUT_BE32(row + 44, slot->observation_pending && ! (settling && slot->pending != NULL) ? 1U : 0U);
}

static bool ledgerReadSlot(authenticationclient_tstate_t *ts, const uint8_t *row)
{
    const uint64_t  id = GET_BE64(row), membership = GET_BE64(row + 8);
    const user_ud_t owed   = {.u = GET_BE64(row + 16), .d = GET_BE64(row + 24)};
    const uint64_t  report = GET_BE64(row + 32);
    const uint32_t  u = GET_BE16(row + 40), d = GET_BE16(row + 42), observed = GET_BE32(row + 44);
    if (id == 0 || membership == 0 || ((owed.u != 0 || owed.d != 0) && report == 0) ||
        u >= kUserTrafficMultiplierScale || d >= kUserTrafficMultiplierScale || observed > 1)
        return false;
    if (report == 0 && u == 0 && d == 0 && ! observed)
    {
        ledger_slot_t *old = ledgerLookup(ts->ledger, id, membership);
        if (old != NULL)
        {
            ledger_map_t_erase(&ts->ledger->slots, old->key);
            memoryFree(old);
        }
        return true;
    }
    ledger_slot_t *slot = authenticationclientLedgerSlot(ts, id, membership);
    if (slot == NULL)
        return false;
    slot->owed                = owed;
    slot->report_ms           = report;
    slot->remainder_u         = u;
    slot->remainder_d         = d;
    slot->observation_pending = observed != 0;
    return true;
}

static bool ledgerReadRecord(void *ctx, const uint8_t *bytes, size_t size)
{
    authenticationclient_tstate_t *ts     = ctx;
    authenticationclient_ledger_t *ledger = ts->ledger;
    if (size < kLedgerHeader || ! memoryEqual(bytes, "WWL1", 4) ||
        ! memoryEqual(bytes + kLedgerProducer, ledger->producer.bytes, SHA256_DIGEST_SIZE))
        return false;
    const uint64_t sequence = GET_BE64(bytes + kLedgerSequence);
    const uint32_t length = GET_BE32(bytes + kLedgerBatch), count = GET_BE32(bytes + kLedgerCount);
    uint8_t        decoded[32];
    if (length > kAuthenticationClientMaxMessagePayload - kAuthenticationClientRequestHeaderSize ||
        count > ledger->max_slots || size != kLedgerHeader + length + (size_t) count * kLedgerRow ||
        ! asciiHexDecodeBytes(bytes + kLedgerEpoch, 64, decoded, sizeof(decoded)) ||
        ! asciiHexDecodeBytes(bytes + kLedgerLineage, 32, decoded, 16) ||
        (ledger->bound && (! memoryEqual(ledger->epoch, bytes + kLedgerEpoch, 64) ||
                           ! memoryEqual(ledger->lineage, bytes + kLedgerLineage, 32) ||
                           sequence < ts->last_ack_sequence || sequence - ts->last_ack_sequence > 1 ||
                           (sequence == ts->last_ack_sequence &&
                            ! memoryEqual(ts->last_ack_digest, bytes + kLedgerDigest, SHA256_DIGEST_SIZE)))))
        return false;
    memoryCopy(ledger->epoch, bytes + kLedgerEpoch, 64);
    memoryCopy(ledger->lineage, bytes + kLedgerLineage, 32);
    ledger->bound         = true;
    ts->last_ack_sequence = sequence;
    memoryCopy(ts->last_ack_digest, bytes + kLedgerDigest, SHA256_DIGEST_SIZE);
    cJSON_free(ts->pending_batch);
    ts->pending_batch        = NULL;
    ts->pending_batch_length = length;
    if (length != 0)
    {
        ts->pending_batch = cJSON_malloc((size_t) length + 1);
        memoryCopy(ts->pending_batch, bytes + kLedgerHeader, length);
        ts->pending_batch[length] = '\0';
    }
    const uint8_t *row = bytes + kLedgerHeader + length;
    for (size_t i = 0; i < count; ++i, row += kLedgerRow)
        if (! ledgerReadSlot(ts, row))
            return false;
    return true;
}

static bool ledgerRecoverBatch(authenticationclient_tstate_t *ts)
{
    if (ts->pending_batch == NULL)
        return true;
    cJSON *root = configLexicalParseBoundedQuiet(
        ts->pending_batch, ts->pending_batch_length, 3, 7 + 11 * kAuthenticationClientMaxBatchEntries);
    const cJSON *epoch = cJSON_GetObjectItemCaseSensitive(root, "epoch");
    const cJSON *users = cJSON_GetObjectItemCaseSensitive(root, "users");
    uint64_t     sequence;
    const size_t count = (size_t) cJSON_GetArraySize(users);
    bool         ok    = cJSON_IsObject(root) && cJSON_GetArraySize(root) == 3 && cJSON_IsString(epoch) &&
              strcmp(epoch->valuestring, ts->accounting_epoch) == 0 &&
              getUint64FromJson(&sequence, cJSON_GetObjectItemCaseSensitive(root, "sequence")) &&
              sequence == ts->next_batch_sequence && cJSON_IsArray(users) && count != 0 &&
              count <= kAuthenticationClientMaxBatchEntries;
    if (ok)
    {
        ts->pending_entries = memoryCalloc(count, sizeof(*ts->pending_entries));
        for (const cJSON *row = users->child; row != NULL; row = row->next)
        {
            authenticationclient_accounting_entry_t *entry = &ts->pending_entries[ts->pending_entries_count++];
            if (! cJSON_IsObject(row) || cJSON_GetArraySize(row) != 5 ||
                ! getUint64FromJson(&entry->id, cJSON_GetObjectItemCaseSensitive(row, "id")) || entry->id == 0 ||
                ! getUint64FromJson(&entry->membership, cJSON_GetObjectItemCaseSensitive(row, "membership")) ||
                entry->membership == 0 ||
                ! getUint64FromJson(&entry->delta.u, cJSON_GetObjectItemCaseSensitive(row, "up")) ||
                ! getUint64FromJson(&entry->delta.d, cJSON_GetObjectItemCaseSensitive(row, "down")) ||
                ! getUint64FromJson(&entry->first_usage_at_ms,
                                    cJSON_GetObjectItemCaseSensitive(row, "first-usage-at-ms")) ||
                entry->first_usage_at_ms == 0)
            {
                ok = false;
                break;
            }
            ledger_slot_t *slot = authenticationclientLedgerSlot(ts, entry->id, entry->membership);
            if (slot == NULL || slot->pending != NULL)
            {
                ok = false;
                break;
            }
            slot->pending = entry;
        }
    }
    cJSON_Delete(root);
    return ok;
}

bool authenticationclientLedgerOpen(authenticationclient_tstate_t *ts, const cJSON *settings)
{
    authenticationclient_ledger_t *ledger = memoryAllocateZero(sizeof(*ledger));
    ts->ledger                            = ledger;
    ledger->max_slots                     = (size_t) min((uint64_t) kLedgerMaxSlots, ts->sync_max_bytes / 384);
    ledger->slots                         = ledger_map_t_init();
    const cJSON *path                     = cJSON_GetObjectItemCaseSensitive(settings, "journal-path");
    if (path == NULL)
        return true;
    if (! jsonObjectFieldStringsAreExact(settings, "journal-path") || ! cJSON_IsString(path) ||
        path->valuestring[0] == '\0' ||
        wCryptoSHA256(&ledger->producer, (const uint8_t *) ts->name, strlen(ts->name)) != kWCryptoOk)
    {
        LOGE("AuthenticationClient: invalid journal-path or producer identity");
        return false;
    }
    ledger->journal = authenticationJournalOpen(path->valuestring, ledgerReadRecord, ts);
    if (ledger->journal == NULL)
    {
        LOGE("AuthenticationClient: cannot acquire or recover usage journal");
        return false;
    }
    if (! ledger->bound)
        return true;
    memoryCopy(ts->accounting_epoch, ledger->epoch, sizeof(ts->accounting_epoch));
    memoryCopy(ts->lineage, ledger->lineage, sizeof(ts->lineage));
    if (ts->last_ack_sequence == UINT64_MAX)
    {
        LOGE("AuthenticationClient: recovered checkpoint sequence exhausted");
        return false;
    }
    ts->next_batch_sequence = ts->last_ack_sequence + 1;
    if (! ledgerRecoverBatch(ts))
    {
        LOGE("AuthenticationClient: invalid pending journal attempt");
        return false;
    }
    /* No membership is trusted before the first complete installation.
     * Only the exact retained attempt is eligible for early replay. */
    c_foreach(it, ledger_map_t, ledger->slots)
    {
        ledger_slot_t *slot = it.ref->second;
        if (slot->observation_pending && slot->report_ms == 0 && slot->pending == NULL)
            return false;
        slot->detached = true;
        ts->orphan_debt_count += slot->report_ms != 0;
    }
    return true;
}

static bool ledgerWriteRecord(authenticationclient_tstate_t *ts, const uint8_t *ack_digest)
{
    authenticationclient_ledger_t *ledger  = ts->ledger;
    const bool                     compact = authenticationJournalRequiresReplacement(ledger->journal) ||
                         authenticationJournalSize(ledger->journal) >= kLedgerCompactAt;
    const size_t   count  = compact ? (size_t) ledger_map_t_size(&ledger->slots) : ledger->changed_count;
    const uint32_t length = ack_digest != NULL ? 0 : ts->pending_batch_length;
    const size_t   size   = kLedgerHeader + length + count * kLedgerRow;
    uint8_t       *bytes  = memoryAllocate(size);
    memoryCopy(bytes, "WWL1", 4);
    memoryCopy(bytes + kLedgerProducer, ledger->producer.bytes, SHA256_DIGEST_SIZE);
    memoryCopy(bytes + kLedgerEpoch, ledger->epoch, 64);
    memoryCopy(bytes + kLedgerLineage, ledger->lineage, 32);
    PUT_BE64(bytes + kLedgerSequence, ack_digest != NULL ? ts->next_batch_sequence : ts->last_ack_sequence);
    memoryCopy(bytes + kLedgerDigest, ack_digest != NULL ? ack_digest : ts->last_ack_digest, SHA256_DIGEST_SIZE);
    PUT_BE32(bytes + kLedgerBatch, length);
    PUT_BE32(bytes + kLedgerCount, (uint32_t) count);
    if (length != 0)
        memoryCopy(bytes + kLedgerHeader, ts->pending_batch, length);
    uint8_t *row = bytes + kLedgerHeader + length;
    if (compact)
    {
        c_foreach(it, ledger_map_t, ledger->slots)
        {
            ledgerWriteSlot(row, it.ref->second, ack_digest != NULL);
            row += kLedgerRow;
        }
    }
    else
    {
        for (const ledger_slot_t *slot = ledger->changed; slot != NULL; slot = slot->next_changed)
        {
            ledgerWriteSlot(row, slot, ack_digest != NULL);
            row += kLedgerRow;
        }
    }
    assert(row == bytes + size);
    const bool saved = compact ? authenticationJournalReplace(ledger->journal, bytes, size)
                               : authenticationJournalAppend(ledger->journal, bytes, size);
    memorySecureZero(bytes, size);
    memoryFree(bytes);
    return saved;
}

/* Called on worker 0 (or after drain), without the cache or control locks.
 * Passing an ACK commits the next checkpoint and retire operation together.
 * On definite failure the exact attempt and every newer charge stay owned. */
bool authenticationclientLedgerCommit(authenticationclient_tstate_t *ts, const uint8_t *ack_digest)
{
    authenticationclient_ledger_t *ledger = ts->ledger;
    if (ledger->journal != NULL)
    {
        const bool ok = ledgerWriteRecord(ts, ack_digest);
        mutexLock(&ts->control_mutex);
        const bool failed  = ts->journal_failed;
        ts->journal_failed = ! ok;
        mutexUnlock(&ts->control_mutex);
        if (! ok)
        {
            if (ledger->failures != UINT64_MAX)
                ++ledger->failures;
            if (! failed)
                LOGE("AuthenticationClient: usage journal unavailable, suspending admissions and submissions");
            return false;
        }
        ledger->flush_valid = true;
        ledger->flush_ms    = authenticationclientLocalTimeMS();
    }
    while (ledger->changed != NULL)
    {
        ledger_slot_t *slot = ledger->changed;
        ledger->changed     = slot->next_changed;
        slot->next_changed  = NULL;
        slot->changed       = false;
        if (slot->detached && slot->pending == NULL && slot->report_ms == 0 && ! slot->remainder_u &&
            ! slot->remainder_d)
        {
            /* Only worker 0 mutates membership. A proven missing-account
             * reply can precede its removal event on the live cache. */
            const user_t *user = usersLookupByIdentifier(ts->users, slot->key.id);
            if (user == NULL || user->membership != slot->key.membership)
            {
                ledger_map_t_erase(&ledger->slots, slot->key);
                memoryFree(slot);
            }
        }
    }
    ledger->changed_count = 0;
    return true;
}

bool authenticationclientLedgerSession(authenticationclient_tstate_t *ts)
{
    if (! ts->distributed)
        return true;
    if (ts->ledger == NULL && ! authenticationclientLedgerOpen(ts, NULL))
        return false;
    authenticationclient_ledger_t *ledger = ts->ledger;
    if (ledger->bound)
        return strcmp(ts->lineage, ledger->lineage) == 0 && strcmp(ts->accounting_epoch, ledger->epoch) == 0;
    memoryCopy(ledger->epoch, ts->accounting_epoch, sizeof(ledger->epoch));
    memoryCopy(ledger->lineage, ts->lineage, sizeof(ledger->lineage));
    ledger->bound = true;
    /* A disk refusal closes local admission until the independent flush
     * succeeds. It does not imply a conflicting server lineage. */
    discard authenticationclientLedgerCommit(ts, NULL);
    return true;
}

static bool ledgerFlush(authenticationclient_tstate_t *ts)
{
    if (! ts->ledger->bound)
        return true;
    rwlockWriteLock(&ts->users_lock);
    authenticationclientLedgerCollectLocked(ts);
    rwlockWriteUnlock(&ts->users_lock);
    return (! ts->journal_failed && ts->ledger->changed == NULL) || authenticationclientLedgerCommit(ts, NULL);
}

static void ledgerFlushTimer(wtimer_t *timer)
{
    tunnel_t                      *t     = weventGetUserdata(timer);
    authenticationclient_tstate_t *ts    = tunnelGetState(t);
    const bool                     retry = ts->journal_failed;
    if (ledgerFlush(ts) && retry && ts->control_line)
        discard tunnelRunRoot(t, ts->control_line, authenticationclientSyncWake, t);
}

bool authenticationclientLedgerStart(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (ts->ledger == NULL || ts->ledger->journal == NULL)
        return true;
    ts->journal_timer = wtimerAdd(getWorkerLoop(0), ledgerFlushTimer, kLedgerFlushMs, INFINITE);
    if (ts->journal_timer == NULL)
    {
        authenticationclientRequiredWorkFailed(t, "usage journal timer");
        return false;
    }
    weventSetUserData(ts->journal_timer, t);
    return true;
}

void authenticationclientLedgerDestroy(authenticationclient_tstate_t *ts, bool flush)
{
    authenticationclient_ledger_t *ledger = ts->ledger;
    if (ledger == NULL)
        return;
    if (flush && ledger->journal != NULL && ! ledgerFlush(ts))
        LOGE("AuthenticationClient: final usage journal flush failed, unflushed local traffic may be lost");
    authenticationJournalClose(ledger->journal);
    c_foreach(it, ledger_map_t, ledger->slots) memoryFree(it.ref->second);
    ledger_map_t_drop(&ledger->slots);
    memoryFree(ledger);
    ts->ledger = NULL;
}
