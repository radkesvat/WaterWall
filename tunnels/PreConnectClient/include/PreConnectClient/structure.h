#pragma once

#include "wwapi.h"

typedef struct preconnectclient_spare_s preconnectclient_spare_t;

typedef struct preconnectclient_worker_pool_s
{
    /* Every spare this worker owns, in any phase; drained on worker stop. */
    preconnectclient_spare_t *owned_spares;
    /* Established spares not yet taken, oldest first. */
    preconnectclient_spare_t *ready_head;
    preconnectclient_spare_t *ready_tail;
    /* One owner-worker monotonic deadline for a delayed recovery trial. */
    wtimer_t              *retry_timer;
    local_idle_table_t    *unused_spares;
    tunnel_feedback_wait_t open_feedback; // One Init outcome per worker, never waits for remote Est.
    /* Queued healthy opens plus spares waiting for Est; excludes retry_timer. */
    uint32_t connecting_count;
    uint32_t ready_count;
    /* Failed unused spares since the last successful handoff or ready expiry. */
    uint32_t failure_streak;
} preconnectclient_worker_pool_t;

typedef struct preconnectclient_tstate_s
{
    uint32_t minimum_unused;
    uint32_t unused_timeout_ms;

    MSVC_ATTR_ALIGNED_16 preconnectclient_worker_pool_t workers[] GNU_ATTR_ALIGNED_16;
} preconnectclient_tstate_t;

typedef enum preconnectclient_spare_phase_e
{
    kPreConnectClientSpareConnecting = 0,
    kPreConnectClientSpareReady,
    kPreConnectClientSpareActive
} preconnectclient_spare_phase_e;

struct preconnectclient_spare_s
{
    preconnectclient_spare_t      *owned_next;
    preconnectclient_spare_t      *owned_prev;
    preconnectclient_spare_t      *ready_next;
    preconnectclient_spare_t      *ready_prev;
    local_idle_item_t             *idle_handle;
    tunnel_t                      *t;
    line_t                        *carrier;     /* owned, toward next */
    line_t                        *application; /* borrowed from prev once taken */
    preconnectclient_spare_phase_e phase;
    /* Downstream payload from next before the spare is taken, and during the handoff. */
    buffer_queue_t         pending_payloads;
    buffer_budget_t        pending_budget;
    tunnel_feedback_wait_t delivery;
    bool            pending_pause : 1;
    bool              handing_off : 1;
    bool              read_paused : 1;
};

typedef struct preconnectclient_lstate_s
{
    preconnectclient_spare_t *spare;
    bool                      direct; /* Only during a direct Init before transparent handoff. */
} preconnectclient_lstate_t;

typedef enum preconnectclient_close_origin_e
{
    kPreConnectClientCloseInternal = 0,
    kPreConnectClientCloseFromNext,
    kPreConnectClientCloseFromPrev,
    kPreConnectClientCloseHeldOverflow
} preconnectclient_close_origin_e;

enum
{
    kTunnelStateSize                      = sizeof(preconnectclient_tstate_t),
    kLineStateSize                        = sizeof(preconnectclient_lstate_t),
    kPreConnectClientDefaultMinimumUnused = 4,
    kPreConnectClientMaxMinimumUnused     = 64,
    kPreConnectClientMaxOpening           = 4,
    kPreConnectClientDefaultUnusedTimeout = 30 * 1000,
    kPreConnectClientHeldBytes            = 64 * 1024,
    kPreConnectClientHeldCharge           = 256 * 1024,
    kPreConnectClientRetryBaseMs          = 500,
    kPreConnectClientRetryMaxMs           = 30 * 1000,
    kPreConnectClientFailureStreakCap     = 16
};

WW_EXPORT void      preconnectclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t *preconnectclientTunnelCreate(node_t *node);

void preconnectclientTunnelOnStart(tunnel_t *t);
void preconnectclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectclientTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);

void preconnectclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void preconnectclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void preconnectclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void preconnectclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void preconnectclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void preconnectclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void preconnectclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void preconnectclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void preconnectclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void preconnectclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

void preconnectclientLinestateInitialize(preconnectclient_lstate_t *ls, preconnectclient_spare_t *spare);
void preconnectclientLinestateDestroy(tunnel_t *t, line_t *l);

void preconnectclientRefill(tunnel_t *t, wid_t wid);
void preconnectclientRequestRefillOnWorker(tunnel_t *t, wid_t wid);

void preconnectclientOpenSpare(tunnel_t *t, wid_t wid);
void preconnectclientMarkReady(preconnectclient_spare_t *spare);
void preconnectclientTake(preconnectclient_spare_t *spare, line_t *application);
void preconnectclientExpireUnusedSpare(preconnectclient_spare_t *spare);
void preconnectclientCloseSpare(preconnectclient_spare_t *spare, preconnectclient_close_origin_e origin);

/* Replies queue until application Init returns. */
void preconnectclientHandoff(preconnectclient_spare_t *spare, line_t *application);
void preconnectclientAwaitDelivery(preconnectclient_spare_t *spare);
