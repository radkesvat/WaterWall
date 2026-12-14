#pragma once

#include "AuthenticationServer/live.h"

typedef struct live_row_s
{
    uint64_t id, membership;
    uint64_t upload, download;
    uint32_t ips, connections, unknown_sources;
    uint16_t upload_remainder, download_remainder;
} live_row_t;

typedef struct live_part_s
{
    uint64_t    seq, end_ms;
    uint32_t    duration_ms, elapsed_ms, part;
    bool        last;
    size_t      count;
    live_row_t *rows;
} live_part_t;

/* A part is borrowed for this call. Successful admission includes an ignored
 * duplicate or expired window. Neither case affects cumulative accounting. */
const char *authenticationserverLiveAcceptLocked(authenticationserver_tstate_t  *ts,
                                                 authenticationserver_session_t *session, const live_part_t *part,
                                                 uint64_t now_ms);
