#pragma once

#include "structure.h"

enum
{
    kAuthenticationServerLiveMaxBytes = 128U * 1024U * 1024U
};

/* One target-wide clock and coverage sample accompanies every metric.
 * Metrics are unavailable when contributing == 0. */
typedef struct authenticationserver_live_coverage_s
{
    const char *state;
    uint64_t    end_ms, age_ms;
    uint32_t    duration_ms, expected, contributing, missing, late, incompatible, disabled;
} authenticationserver_live_coverage_t;

typedef struct authenticationserver_live_metric_s
{
    uint64_t upload_bps, download_bps;
    uint64_t connected_ips, active_connections, unknown_source_connections;
} authenticationserver_live_metric_t;

/* Hold state_lock through both reads. Sample now_ms from the server accounting clock. */
void authenticationserverLiveCoverageLocked(const authenticationserver_tstate_t *ts, uint64_t now_ms,
                                            authenticationserver_live_coverage_t *out);
void authenticationserverLiveMetricLocked(const authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership,
                                          const authenticationserver_live_coverage_t *coverage,
                                          authenticationserver_live_metric_t         *out);

/* Under exclusive state_lock, except after the final worker barrier. */
void authenticationserverLiveDetachLocked(authenticationserver_tstate_t *ts, authenticationserver_session_t *session);
void authenticationserverLiveDestroy(authenticationserver_tstate_t *ts, authenticationserver_session_t *session);
void authenticationserverLiveTimerCallback(wtimer_t *timer);

sbuf_t *authenticationserverLiveHandle(const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                       tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                       const uint8_t *request_data, uint32_t request_data_len);
