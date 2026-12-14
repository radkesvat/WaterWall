#pragma once

#include "structure.h"

/* Caller initializes users, revisions, db_path, export ceiling and retains
 * ownership of users, db_path and backup_path. Close after every attempt. */
bool authenticationserverStoreOpen(authenticationserver_tstate_t *ts);
bool authenticationserverStoreIsManaged(const authenticationserver_tstate_t *ts);
void authenticationserverStoreClose(authenticationserver_tstate_t *ts);
bool authenticationserverStoreInitialize(authenticationserver_tstate_t *ts, const char *input, bool restore);
bool authenticationserverStoreSave(authenticationserver_tstate_t *ts);
bool authenticationserverStoreNewLineage(authenticationserver_tstate_t *ts);
bool authenticationserverStoreExport(authenticationserver_tstate_t *ts, const char *path);

/* Under exclusive server state ownership, before publishing a new checkpoint. */
bool authenticationserverStoreEnroll(authenticationserver_tstate_t            *ts,
                                     const authenticationserver_auth_client_t *client, const uint8_t epoch[64]);
bool authenticationserverStoreUsage(authenticationserver_tstate_t *ts, const authenticationserver_auth_client_t *client,
                                    uint64_t sequence, const uint8_t digest[SHA256_DIGEST_SIZE],
                                    const uint8_t *request_data, uint32_t request_data_len, uint64_t accounting_now);

bool authenticationserverStorePathsDistinct(const char *left, const char *right);
