#pragma once

#include "wwapi.h"

typedef struct authentication_journal_s authentication_journal_t;
typedef bool (*authentication_journal_read_fn)(void *context, const uint8_t *record, size_t length);

enum
{
    kAuthenticationJournalRecordLimit = 64U * 1024U * 1024U,
    kAuthenticationJournalSizeLimit   = 256U * 1024U * 1024U
};

/* One owner serializes all access. Open locks a stable sibling before reading.
 * Recovery delivers only complete records. A false callback refuses the open. */
authentication_journal_t *authenticationJournalOpen(const char *path, authentication_journal_read_fn read_record,
                                                    void *context);
void                      authenticationJournalClose(authentication_journal_t *journal);
size_t                    authenticationJournalSize(const authentication_journal_t *journal);
/* An uncertain suffix cannot accept more appends. Only a complete, flushed
 * replacement can re-establish the cut while the owner retains the lock. */
bool authenticationJournalRequiresReplacement(const authentication_journal_t *journal);
bool authenticationJournalAppend(authentication_journal_t *journal, const uint8_t *record, size_t length);
/* Replace with a single complete transaction, or NULL, 0 to compact to empty. */
bool authenticationJournalReplace(authentication_journal_t *journal, const uint8_t *record, size_t length);

/* Server startup also owns a primary checkpoint. Acquire exclusion first, then
 * validate the primary before replaying the suffix. */
authentication_journal_t *authenticationJournalLock(const char *path);
bool                      authenticationJournalPresent(const authentication_journal_t *journal);
bool authenticationJournalRecover(authentication_journal_t *journal, authentication_journal_read_fn read_record,
                                  void *context);
