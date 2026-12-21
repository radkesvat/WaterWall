#pragma once

#include "MuxCommon/mux_line.h"

typedef mux_line_t         muxserver_lstate_t;
typedef mux_parent_state_t muxserver_parent_state_t;

void muxserverDeferChild(tunnel_t *t, muxserver_lstate_t *child);
void muxserverSyncChildSource(tunnel_t *t, muxserver_lstate_t *child);

typedef struct muxserver_detached_registry_s
{
    muxserver_lstate_t *head;
    uint32_t            count;
    buffer_budget_t     queue_budget;
    uint32_t            blocked_count;
    size_t              blocked_charge; // Writable deliveries retain registry ownership but consume no blocked quota.
} muxserver_detached_registry_t;

typedef struct muxserver_worker_state_s
{
    mux_credit_worker_t           credit;
    muxserver_detached_registry_t detached_registry;
    buffer_budget_t               pending_close_budget;
    mux_deferred_closes_t         deferred_closes;
    uint64_t                      pressure_generation;
    local_idle_table_t           *child_idle_table;
    unsigned                      close_depth;
} muxserver_worker_state_t;

static inline bool muxserverAdmissionClosedOnWorker(const muxserver_worker_state_t *worker)
{
    return worker->deferred_closes.quiesced;
}

typedef struct muxserver_tstate_s
{
    mux_memory_budget_t memory_budget;
    mux_limits_t        limits;
    uint32_t max_live_children; // Zero disables the configured aggregate ceiling.
    uint32_t memory_fallback_max_live_children;
    uint32_t initial_child_idle_timeout_ms;
    uint32_t active_child_idle_timeout_ms;
    uint32_t memory_high_watermark_percent;
    uint32_t memory_low_watermark_percent;
    uint32_t memory_reserve;
    uint32_t workers_count;
    uint8_t  flow_control; // kMuxReactive or kMuxCredit
    uint8_t  selector_source;
    bool     log_main_line_stats;
    bool     keepalive;
    bool     adaptive_window;

    atomic_uint               live_children_count;
    atomic_ullong             memory_admission_state;
    atomic_log_rate_limiter_t resource_admission_log_limiter;
    atomic_log_rate_limiter_t protocol_abuse_log_limiter;
    atomic_log_rate_limiter_t memory_transition_log_limiter;
    atomic_log_rate_limiter_t idle_expiry_log_limiter;

    muxserver_worker_state_t worker_states[];
} muxserver_tstate_t;

typedef enum muxserver_admission_reason_e
{
    kMuxServerAdmissionAllowedFresh,
    kMuxServerAdmissionAllowedFallback,
    kMuxServerAdmissionRejectedPressure,
    kMuxServerAdmissionRejectedFallbackCeiling,
    kMuxServerAdmissionRejectedHardCeiling,
} muxserver_admission_reason_t;

typedef struct muxserver_memory_admission_s
{
    uint32_t                        effective_ceiling; // Zero means unlimited; fallback always supplies a ceiling.
    uint64_t                        snapshot_generation;
    system_memory_snapshot_status_t snapshot_status;
    muxserver_admission_reason_t    reason;
    bool                            permits_memory;
    bool                            gate_transitioned;
    bool                            gate_closed;
} muxserver_memory_admission_t;

enum
{
    kTunnelStateSize                      = sizeof(muxserver_tstate_t),
    kLineStateSize                        = sizeof(muxserver_lstate_t),
    kConcurrencyModeTimer                 = kDvsFirstOption,
    kConcurrencyModeCounter               = kDvsSecondOption,
    kMuxParentBufferLimitUnlimited        = 0,
    kMuxMainLineStatsLogIntervalMs        = 5000,
    kMuxServerRejectedOpenBurst           = 1024,
    kMuxServerRejectedOpenRefillPerSecond = 64,
    kMuxServerAdmissionLogIntervalMs      = 5000,
};

WW_EXPORT void         muxserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *muxserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t muxserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void muxserverTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);
void muxserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void muxserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void muxserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void muxserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void muxserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void muxserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void muxserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void muxserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void muxserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void muxserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void muxserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void muxserverTunnelDownstreamResume(tunnel_t *t, line_t *l);

void muxserverLinestateInitialize(tunnel_t *t, muxserver_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id);
void muxserverLinestateDestroy(tunnel_t *t, muxserver_lstate_t *ls);
void muxserverScheduleParentStatsLog(tunnel_t *t, line_t *parent_l);

/* Both decoders retain and recheck the parent before parsing another frame. */
void                 muxserverOpenChild(tunnel_t *t, line_t *parent_l, mux_cid_t cid);
muxserver_memory_admission_t muxserverEvaluateMemoryAdmission(muxserver_tstate_t *ts);
bool                         muxserverTryReserveLiveChildSlot(muxserver_tstate_t *ts, uint32_t effective_ceiling);
void                         muxserverReleaseLiveChildSlot(muxserver_tstate_t *ts);
bool                         muxserverConsumeRejectedOpenToken(muxserver_lstate_t *parent_ls, uint64_t now_ms);
bool                         muxserverEnsureChildIdleTable(tunnel_t *t, line_t *l);
void                         muxserverArmChildIdle(tunnel_t *t, muxserver_lstate_t *child_ls);
void                         muxserverRefreshChildIdle(tunnel_t *t, muxserver_lstate_t *child_ls);

/**
 * Retire one child of a still-live parent connection. Reactive submits Close to parent output.
 * Credit retains the session until it settles the queued data and terminal controls.
 *
 * MuxServer creates its child lines, so it is also the node that destroys them.
 *
 * @param notify_child_next send Finish to the child's next side. Must be false when this close is the reaction to
 *                          a Finish received from that same side.
 *
 * The parent may be dead afterwards. A caller that continues must hold its own parent reference and
 * recheck parent life/state. A received Finish always destroys the owned child before returning.
 * A nested local close stages the unlinked child for Finish and destruction after the active close returns.
 */
void muxserverCloseChildKeepParent(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                   muxserver_lstate_t *child_ls, bool notify_child_next);
bool muxserverDeferChildDelivery(tunnel_t *t, muxserver_lstate_t *child);
void muxserverDeliverChildData(tunnel_t *t, muxserver_lstate_t *child);
void muxserverSetDetachedPaused(tunnel_t *t, muxserver_lstate_t *child, bool paused);
bool muxserverAdvancePeerClose(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *child_ls);
void muxserverFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls);
void muxserverAbortDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls, bool notify_child_next);
void muxserverHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_prev);
muxserver_detached_registry_t *muxserverGetDetachedRegistry(tunnel_t *t, line_t *child_l);
muxserver_worker_state_t      *muxserverGetWorkerState(tunnel_t *t, line_t *line);

/* Complete deferred producer permission after Init/Est; caller holds the child. */
void muxserverChildSourceStarted(tunnel_t *t, line_t *child_l);
