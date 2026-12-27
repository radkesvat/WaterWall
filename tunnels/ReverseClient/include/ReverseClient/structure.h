#pragma once

#include "ReverseClient/reverseclient_activation.h"
#include "ReverseClient/reverseclient_handshake.h"
#include "wwapi.h"

typedef struct reverseclient_pair_s reverseclient_pair_t;

typedef struct reverseclient_worker_state_s
{
    reverseclient_pair_t  *owned_pairs;
    local_idle_table_t    *spare_deadlines;
    wtimer_t              *retry_timer;
    uint32_t               unused_count;
    uint32_t               connecting_count; // Includes queued opens until dispatch or cancellation.
    uint32_t               retry_base_ms;    // Zero during normal refill.
    bool                   stopping;
} reverseclient_worker_state_t;

typedef struct reverseclient_tstate_s
{
    tunnel_t                    *destination_entry;
    uint8_t                     *handshake_bytes;
    uint32_t                     handshake_length;
    uint32_t                     minimum_unused;
    uint32_t                     unused_timeout_ms;
    atomic_u32_t                 active_pairs;
    reverseclient_worker_state_t workers[];
} reverseclient_tstate_t;

typedef enum reverseclient_pair_phase_e
{
    kReverseClientPairConnecting = 0,
    kReverseClientPairUnused,
    kReverseClientPairActive
} reverseclient_pair_phase_e;

typedef struct reverseclient_activation_s
{
    sbuf_t                     *initial_payload;
    buffer_queue_t              pending;
    buffer_budget_t             budget;
    buffer_budget_reservation_t initial_reservation;
    uint32_t                    remaining;
    uint32_t                    reentry_bytes;
    uint32_t                    reentry_deliveries;
    uint8_t                     header[kReverseActivationHeaderSize];
    uint8_t                     header_length;
    bool                        dispatching;
    bool                        source_held;
    bool                        destination_paused;
} reverseclient_activation_t;

struct reverseclient_pair_s
{
    reverseclient_pair_t  *next;
    reverseclient_pair_t  *prev;
    local_idle_item_t     *idle_handle;
    wloop_deferred_t       wake;
    tunnel_feedback_wait_t delivery;
    close_drain_t          drain;
    unsigned               refs;
    bool                   closing;

    tunnel_t                       *t;
    line_t                         *transport_line;
    line_t                         *destination_line;
    reverseclient_activation_t      activation;
    reverseclient_pair_phase_e      phase;
    bool                            handshake_submitted : 1;
    bool                            destination_init_sent : 1;
    bool                            pending_destination_pause : 1;
    bool                            destination_read_paused : 1;
};

// Until activation, this pair submits exactly one upstream payload to
// its immediate transport. Relays farther along can send their own bytes.
static inline bool reverseclientHandshakeQueued(const reverseclient_pair_t *pair)
{
    return pair->phase != kReverseClientPairActive && pair->handshake_submitted &&
           tunnelReceiverPayloadPending(pair->t->next, pair->transport_line, true);
}

typedef struct reverseclient_lstate_s
{
    reverseclient_pair_t *pair;
} reverseclient_lstate_t;

typedef enum reverseclient_close_origin_e
{
    kReverseClientCloseInternal = 0,
    kReverseClientCloseFailed,
    kReverseClientCloseTransport,
    kReverseClientCloseDestination,
    kReverseClientCloseExpired
} reverseclient_close_origin_e;

enum
{
    kTunnelStateSize                     = sizeof(reverseclient_tstate_t),
    kLineStateSize                       = sizeof(reverseclient_lstate_t),
    kReverseClientDefaultMinimumUnused   = 4,
    kReverseClientDefaultUnusedTimeoutMs = 30 * 1000,
    kReverseClientExpiryJitterPercent    = 15,
    kReverseClientMaxOpening             = 4,
    kReverseClientRetryBaseMs            = 500,
    kReverseClientRetryMaxMs             = 30 * 1000,
    kReverseClientPendingCharge          = 8 * 1024 * 1024,
    kReverseClientPendingBytes           = 2 * 1024 * 1024,
    kReverseClientActivationDeliveries   = 1024
};

void                   reverseclientTunnelOnPrepair(tunnel_t *t);
WW_EXPORT void         reverseclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *reverseclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t reverseclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void reverseclientTunnelOnStart(tunnel_t *t);
void reverseclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void reverseclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void reverseclientTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);
void reverseclientVerifyDrained(const reverseclient_tstate_t *ts);

void reverseclientTunnelUpstreamInit(tunnel_t *t, line_t *l);

void reverseclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void reverseclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void reverseclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void reverseclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void reverseclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

void reverseclientLinestateInitialize(reverseclient_lstate_t *ls, reverseclient_pair_t *pair);
void reverseclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void reverseclientLinestateDestroy(reverseclient_lstate_t *ls);

void   reverseclientQueueInitialRefill(tunnel_t *t, wid_t wid);
void   reverseclientRefill(tunnel_t *t, wid_t wid);
void   reverseclientOpenPair(tunnel_t *t, wid_t wid);
void   reverseclientScheduleWake(reverseclient_pair_t *pair);
void   reverseclientTrySendHandshake(reverseclient_pair_t *pair);
void   reverseclientReceiveActivation(reverseclient_pair_t *pair, sbuf_t *buf);
void   reverseclientMarkActive(reverseclient_pair_t *pair);
void   reverseclientClosePair(reverseclient_pair_t *pair, reverseclient_close_origin_e origin);
size_t reverseclientOwnedPairCount(tunnel_t *t, wid_t wid);
