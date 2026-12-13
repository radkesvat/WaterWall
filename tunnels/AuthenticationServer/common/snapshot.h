#pragma once

#include "AuthenticationServer/structure.h"

/* One immutable encoded table may be shared by sessions that acquire the same
 * configuration and accounting revision. Only session references retain it. */
struct authenticationserver_snapshot_s
{
    size_t   refs, count, charge, capacity;
    size_t  *offsets;
    char    *rows;
    uint64_t config_revision, stats_revision;
};

/* Under the server state write lock, start a new traversal and retain a
 * reference to its rows. Return a protocol error with no reference on failure. */
const char *authenticationserverSnapshotAcquire(authenticationserver_tstate_t  *ts,
                                                authenticationserver_session_t *session);
