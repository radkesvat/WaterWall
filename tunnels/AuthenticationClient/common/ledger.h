#pragma once

#include "../../Internals/AuthenticationCommon/journal.h"
#include "internal.h"

/* Stable, owned values only. A retired slot may survive several table
 * installations, even after the same public ID has been sold again. */
typedef struct ledger_slot_s ledger_slot_t;
struct ledger_slot_s
{
    user_activity_key_t                            key;
    user_ud_t                                      owed;
    uint64_t                                       report_ms;
    uint32_t                                       remainder_u, remainder_d;
    bool                                           detached, changed, observation_pending;
    const authenticationclient_accounting_entry_t *pending;
    uint64_t                                       ordinal;
    ledger_slot_t                                 *previous, *next, *next_changed;
};

static inline size_t ledgerKeyHash(const user_activity_key_t *key)
{
    return (size_t) calcHashBytes(key, sizeof(*key));
}

static inline bool ledgerKeyEqual(const user_activity_key_t *a, const user_activity_key_t *b)
{
    return a->id == b->id && a->membership == b->membership;
}

#define i_type ledger_map_t
#define i_key  user_activity_key_t
#define i_val  ledger_slot_t *
#define i_hash ledgerKeyHash
#define i_eq   ledgerKeyEqual
#include "stc/hmap.h"
#undef i_eq
#undef i_hash
#undef i_val
#undef i_key
#undef i_type

typedef struct authenticationclient_ledger_s
{
    ledger_map_t              slots;
    size_t                    max_slots, changed_count, ready_count;
    ledger_slot_t            *head, *tail, *changed;
    uint64_t                  ordinal;
    authentication_journal_t *journal;
    sha256_hash_t             producer;
    char                      lineage[33], epoch[65];
    uint64_t                  flush_ms, failures;
    bool                      bound, flush_valid;
} authenticationclient_ledger_t;

static inline ledger_slot_t *ledgerLookup(authenticationclient_ledger_t *ledger, uint64_t id, uint64_t membership)
{
    const ledger_map_t_value *entry = ledger_map_t_get(&ledger->slots, (user_activity_key_t) {id, membership});
    return entry == NULL ? NULL : entry->second;
}

ledger_slot_t *authenticationclientLedgerSlot(authenticationclient_tstate_t *ts, uint64_t id, uint64_t membership);
void           authenticationclientLedgerCollectLocked(authenticationclient_tstate_t *ts);
bool           authenticationclientLedgerCommit(authenticationclient_tstate_t *ts, const uint8_t *ack_digest);
bool           authenticationclientLedgerBatch(authenticationclient_tstate_t *ts);
bool authenticationclientLedgerAcknowledge(authenticationclient_tstate_t *ts, const cJSON *json, const uint8_t *digest);
bool authenticationclientLedgerReject(authenticationclient_tstate_t *ts, const cJSON *missing);
