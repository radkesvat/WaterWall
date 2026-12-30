#pragma once

#include "loggers/log_rate_limiter.h"
#include "wlibc.h"

/* A diagnostic describes what happened. It never authorizes a send or
 * changes how a line closes. Zero is also the initial state on pool reuse. */
typedef enum
{
    kLineFailureNone,
    kLineFailureUnspecified,
    kLineFailureDns,
    kLineFailureSetup,
    kLineFailureConnect,
    kLineFailureConnectTimeout,
    kLineFailureTransport,
    kLineFailureIdleTimeout,
    kLineFailureProtocol,
    kLineFailurePolicy,
    kLineFailureDelivery,
    kLineFailureCapacity,
    kLineFailureCloseDeadline,
    kLineFailureMisuse,
    kLineFailureShutdown,
    kLineFailureCount
} line_failure_t;

typedef enum
{
    kLineFailureNoDirection,
    kLineFailureUpload,
    kLineFailureDownload
} line_failure_direction_t;

typedef struct
{
    line_failure_t           cause;
    line_failure_t           abort_cause; // A rejected opening can later lose a required drain.
    line_failure_direction_t direction;
    int                      error; // Native error if known.
    uint16_t                 slot;  // UINT16_MAX for the dispatcher.
    size_t                   queued_bytes;
    size_t                   retained_charge;
} line_failure_info_t;

/* One fixed-size sample per cause on the owner worker. Never retain a
 * reference to the line, tunnel, address or user in a pending report. */
typedef struct
{
    log_rate_limiter_t  rate;
    uint64_t            aborts;
    line_failure_info_t sample;
    char                source[64];
} line_failure_bucket_t;
