#pragma once

#include "MuxCommon/mux_line.h"

typedef mux_line_t         muxclient_lstate_t;
typedef mux_parent_state_t muxclient_parent_state_t;

void muxclientDeferChild(tunnel_t *t, muxclient_lstate_t *child);
void muxclientSyncChildSource(tunnel_t *t, muxclient_lstate_t *child);

typedef struct muxclient_worker_state_s
{
    muxclient_lstate_t   *owned_parents;
    line_t               *unsatisfied_line;
    local_idle_table_t   *keepalive_table;
    buffer_budget_t       detached_queue_budget;
    buffer_budget_t       pending_loss_queue_budget; // Child queues waiting for their first detached drain.
    mux_deferred_closes_t deferred_closes;
    uint64_t              pressure_generation;
    mux_credit_worker_t   credit;
    uint32_t              detached_child_count;
    uint32_t              blocked_child_count; // Paused subset of the detached registry.
    size_t                blocked_child_charge;
    uint64_t              next_parent_id;
    uint64_t              next_child_key;
    uint32_t              stall_retired_parents;
} muxclient_worker_state_t;

static inline bool muxclientAdmissionClosedOnWorker(const muxclient_worker_state_t *worker)
{
    return worker->deferred_closes.quiesced;
}

typedef struct muxclient_tstate_s
{
    uint8_t  concurrency_mode; // timer, counter, fixed-connections-count
    uint8_t  flow_control;     // kMuxReactive or kMuxCredit
    uint8_t  selector_source;
    uint32_t concurrency_duration;
    uint32_t concurrency_capacity;
    uint32_t fixed_connections_count;
    uint32_t ping_interval_ms;
    uint32_t pong_timeout_ms;
    bool     keepalive;
    bool     adaptive_window;
    mux_memory_budget_t memory_budget;
    mux_limits_t        limits;
    uint32_t workers_count;
    bool     log_main_line_stats;

    line_t                  **fixed_parent_lines;

    muxclient_worker_state_t worker_states[];
} muxclient_tstate_t;

enum
{
    kMuxDefaultPingIntervalMs             = 15000,
    kMuxDefaultPongTimeoutMs              = 45000,
    kMuxKeepaliveRetryMs                  = 1000,
    kTunnelStateSize                      = sizeof(muxclient_tstate_t),
    kLineStateSize                        = sizeof(muxclient_lstate_t),
    kConcurrencyModeTimer                 = kDvsFirstOption,
    kConcurrencyModeCounter               = kDvsSecondOption,
    kConcurrencyModeFixedConnectionsCount = kDvsThirdOption,
    kMuxParentBufferLimitUnlimited        = 0,
    kMuxMainLineStatsLogIntervalMs        = 5000,
};

WW_EXPORT void         muxclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *muxclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t muxclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void muxclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void     muxclientArmKeepalive(tunnel_t *t, muxclient_lstate_t *parent);
void     muxclientDisarmKeepalive(muxclient_lstate_t *parent);
void     muxclientAcknowledgePong(muxclient_parent_state_t *state);
uint64_t muxclientUnansweredPingMS(const muxclient_tstate_t *ts, const muxclient_parent_state_t *state, uint64_t now);
void     muxclientRetireUnresponsiveParent(tunnel_t *t, muxclient_tstate_t *ts, wid_t wid, line_t **slot);

void muxclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void muxclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void muxclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void muxclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void muxclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void muxclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void muxclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void muxclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void muxclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void muxclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

void muxclientLinestateInitialize(tunnel_t *t, muxclient_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id);
void muxclientLinestateDestroy(muxclient_lstate_t *ls);
void                 muxclientReleaseChild(tunnel_t *t, line_t *child_l);
bool    muxclientCheckConnectionIsExhausted(muxclient_tstate_t *ts, muxclient_lstate_t *ls);
void    muxclientForgetParentSelection(muxclient_tstate_t *ts, wid_t wid, line_t *parent_l);
/* Only from child Init, so a new carrier's Init waits for the child to join. */
line_t *muxclientGetParentLineForNewChild(tunnel_t *t, line_t *child_l);
void    muxclientScheduleParentStatsLog(tunnel_t *t, line_t *parent_l);

/**
 * Finish and release a parent line that this node owns and that has no children left.
 */
void muxclientCloseIdleExhaustedParentLine(tunnel_t *t, muxclient_tstate_t *ts, wid_t wid, line_t *parent_l,
                                           muxclient_lstate_t *parent_ls);

/**
 * Unlink a child of a live parent and settle the application line. Reactive Mux
 * submits the owed Close, preceded by Open if necessary. Credit Mux leaves
 * staged data and terminal markers with the independent wire session.
 *
 * Use managed close only for local retirement. A received Finish already
 * owns the borrowed slot and must never be reflected. The unlinked child
 * may still be awaiting retirement. Do not access its state afterwards.
 * Retain and revalidate the parent if continuing.
 */
void muxclientCloseChildKeepParent(tunnel_t *t, muxclient_tstate_t *ts, line_t *parent_l, muxclient_lstate_t *parent_ls,
                                   muxclient_lstate_t *child_ls, bool notify_child_prev);
void muxclientReconcileOpeningPause(tunnel_t *t, muxclient_lstate_t *child);
bool muxclientDeferOpenChildInput(tunnel_t *t, muxclient_lstate_t *child);
void muxclientSetDetachedPaused(tunnel_t *t, muxclient_lstate_t *child, bool paused);
void muxclientReactiveResumeInput(tunnel_t *t, muxclient_lstate_t *child);
bool muxclientAdvancePeerClose(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child_ls);
void muxclientFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls);
void muxclientAbortDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, bool notify_child_prev);
/* Cancel any queued notification and settle an unlinked child. */
void muxclientFinishPendingChild(tunnel_t *t, muxclient_lstate_t *child_ls, bool notify_child_prev);
void muxclientHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_next);

void muxclientRegisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls);
void muxclientUnregisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls);
void muxclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void muxclientDrainParentOutput(tunnel_t *t, line_t *parent_l);

/* Complete deferred producer permission after Init/Est; caller holds the child. */
void muxclientChildSourceStarted(void *userdata);
