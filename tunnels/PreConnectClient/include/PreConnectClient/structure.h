#pragma once

#include "../../../Internals/spare_refill_state.h"

typedef struct preconnectclient_spare_s preconnectclient_spare_t;

typedef struct preconnectclient_worker_pool_s
{
    /* Every spare this worker owns, in any phase; drained on worker stop. */
    preconnectclient_spare_t *owned_spares;
    /* Established spares not yet taken, oldest first. */
    preconnectclient_spare_t *ready_head;
    preconnectclient_spare_t *ready_tail;
    local_idle_table_t       *unused_spares;
    spare_refill_t            refill;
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
    bool                   handing_off;
};

typedef struct preconnectclient_lstate_s
{
    preconnectclient_spare_t *spare;
} preconnectclient_lstate_t;

typedef enum preconnectclient_close_origin_e
{
    kPreConnectClientCloseInternal = 0,
    kPreConnectClientCloseFromNext,
    kPreConnectClientCloseFromPrev,
    kPreConnectClientCloseWithdrawn,
} preconnectclient_close_origin_e;

enum
{
    kTunnelStateSize                      = sizeof(preconnectclient_tstate_t),
    kLineStateSize                        = sizeof(preconnectclient_lstate_t),
    kPreConnectClientDefaultMinimumUnused = 4,
    kPreConnectClientMaxMinimumUnused     = 64,
    kPreConnectClientDefaultUnusedTimeout = 30 * 1000
};

WW_EXPORT void      preconnectclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t *preconnectclientTunnelCreate(node_t *node);

void preconnectclientTunnelOnStart(tunnel_t *t);
void preconnectclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectclientTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);

void preconnectclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t preconnectclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void preconnectclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void preconnectclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t preconnectclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void preconnectclientLinestateInitialize(preconnectclient_lstate_t *ls, preconnectclient_spare_t *spare);
void preconnectclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);

void preconnectclientReportQueueRefusal(wid_t wid, worker_message_cancel_reason_e reason);
void preconnectclientRefill(tunnel_t *t, wid_t wid);
void preconnectclientRequestRefillOnWorker(tunnel_t *t, wid_t wid);

void preconnectclientOpenSpare(tunnel_t *t, wid_t wid);
void preconnectclientMarkReady(preconnectclient_spare_t *spare);
void preconnectclientTake(preconnectclient_spare_t *spare, line_t *application);
void preconnectclientExpireUnusedSpare(preconnectclient_spare_t *spare);
void preconnectclientCloseSpare(preconnectclient_spare_t *spare, preconnectclient_close_origin_e origin);

/* Replies queue until application Init returns. */
void preconnectclientHandoff(preconnectclient_spare_t *spare, line_t *application);
void preconnectclientProgress(tunnel_t *t, line_t *l);
void preconnectclientCancelProgress(preconnectclient_spare_t *spare);
void preconnectclientAwaitDelivery(preconnectclient_spare_t *spare);
