#pragma once

#include "../../Internals/AuthenticationCommon/journal.h"
#include "AuthenticationServer/store.h"

/* Producer names remain in the checkpoint while a location is temporarily
 * absent from the configuration. Secrets and session tokens are never saved. */
typedef struct authenticationserver_checkpoint_s
{
    char                                     *name;
    uint8_t                                   epoch[64];
    uint64_t                                  sequence;
    uint8_t                                   digest[SHA256_DIGEST_SIZE];
    struct authenticationserver_checkpoint_s *next;
} authenticationserver_checkpoint_t;

typedef struct authenticationserver_storage_s
{
    wmutex_t                           writer;
    bool                               writer_owned;
    uint64_t                           last_replayed;
    authentication_journal_t          *journal;
    authenticationserver_checkpoint_t *producers;
    bool                               managed, initializing, restoring;
} authenticationserver_storage_t;

/* The writer mutex pins users and sessions while state_lock is dropped for
 * disk I/O. Writers enter it first. Pure readers and live metrics use only
 * state_lock and must never acquire writer while holding state_lock. */
void authenticationserverStoreWriteLock(authenticationserver_tstate_t *ts);
bool authenticationserverStoreTryWriteLock(authenticationserver_tstate_t *ts);
void authenticationserverStoreWriteUnlock(authenticationserver_tstate_t *ts);

bool authenticationserverStoreReadImage(authenticationserver_tstate_t *ts, users_t *users, cJSON *json);
bool authenticationserverStoreWriteImage(authenticationserver_tstate_t *ts, cJSON *json, bool portable);
bool authenticationserverStoreAcquire(authenticationserver_tstate_t *ts);
void authenticationserverStoreCompactionComplete(authenticationserver_tstate_t *ts);

/* Temporary before-image of just one editable membership. Exclusive server
 * state ownership hides both the transaction and its rollback from readers. */
typedef struct authenticationserver_edit_s
{
    user_t previous;
    bool   copied;
} authenticationserver_edit_t;

bool authenticationserverStoreBeginEdit(authenticationserver_tstate_t *ts, uint64_t id,
                                        authenticationserver_edit_t *edit);
void authenticationserverStoreEndEdit(authenticationserver_edit_t *edit);
bool authenticationserverStoreCommitEdit(authenticationserver_tstate_t *ts, uint64_t id,
                                         authenticationserver_edit_t *edit, bool reset);
bool authenticationserverStoreCommitCreate(authenticationserver_tstate_t *ts, uint64_t id);
/* Under writer and state ownership. Success commits the retirement and
 * removes the indexed user. The caller advances config_revision and publishes
 * the removal with the saved ID and membership before releasing ownership. */
bool authenticationserverStoreRetire(authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership);
bool authenticationserverStorePrepare(authenticationserver_tstate_t *ts);
