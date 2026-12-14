#pragma once

#include "users.h"

/* Private indexed replication transaction. Only for a freshly imported or
 * copied replica, with exclusive external ownership from prepare through
 * commit/discard. The owner exposes handles, never pointers, and makes all
 * subsequent structural changes through this interface. This lets a replica
 * recycle retired slots without changing the general usersRemoveUser contract.
 *
 * A non-null source is a freshly imported standalone user. A null source
 * removes the ID. Commit removes by swap-with-last and then appends the new
 * row, so parallel metadata can follow the same permutation. */
typedef struct users_sync_change_s
{
    user_t *previous, *replacement;
    size_t  position;
} users_sync_change_t;

bool usersPrepareSyncChange(users_t *users, uint64_t id, const user_t *source, users_sync_change_t *change);
void usersCommitSyncChange(users_t *users, users_sync_change_t *change);
void usersDiscardSyncChange(users_sync_change_t *change);
