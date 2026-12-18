#pragma once

#include "MuxCommon/credit/parent.h"
#include "MuxCommon/mux_child_flow.h"
#include "MuxCommon/mux_deferred_close.h"
#include "MuxCommon/mux_limits.h"
#include "MuxCommon/mux_parent_output.h"
#include "MuxCommon/mux_pressure.h"
#include "MuxCommon/mux_settings.h"
#include "MuxCommon/mux_wire.h"
#include "MuxCommon/reactive/pressure.h"
#include "wwapi.h"

typedef struct muxclient_lstate_s muxclient_lstate_t;

#define i_type muxclient_child_map_t
#define i_key  mux_cid_t
#define i_val  muxclient_lstate_t *
#include "stc/hmap.h"
#undef i_val
#undef i_key
#undef i_type

typedef struct muxclient_parent_state_s
{
    mux_credit_parent_t  *credit;
    line_t              **selection_slot;
    local_idle_item_t    *ping_item;
    local_idle_item_t    *pong_deadline_item;
    mux_hold_list_t       local_holds;
    mux_parent_output_t   output;
    mux_pressure_t        pressure;
    buffer_budget_t       child_queue_budget;
    uint64_t              memory_charge;
    unsigned              child_close_depth; // A sibling callback can return through this carrier during Close.
    unsigned              receive_depth;     // Nonzero defers enforcement and Resume's kept-byte reparse.
    bool                  defer_children;    // A sibling was closing when a local parent close was requested.
    bool                  receive_enforcing; // Close callbacks may re-enter parser/admission.
    mux_frame_t           read_frame;        // Header remains cached while its body is consumed incrementally.
    mux_length_t          read_remaining;
    bool                  reading_frame;
    bool                  discard_frame; // A missing/closed child cannot acquire the remainder of this frame.
    splice_stream_t      *read_stream;
    muxclient_child_map_t child_map;
    muxclient_lstate_t   *owner_prev;
    muxclient_lstate_t   *owner_next;
    uint64_t              selection_id; // Stable rendezvous identity within the owner worker.
    uint64_t              ping_sent_at_ms;
    uint64_t              next_ping_at_ms;
    uint32_t              ping_token;
    bool                  transport_established;
    bool                  awaiting_pong;
    bool                  peer_keepalive;
    bool                  stall_retired;
    bool                  owned;
} muxclient_parent_state_t;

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
    uint32_t child_buffer_limit;
    uint32_t child_buffer_resume_threshold;
    uint32_t parent_buffer_limit;
    uint32_t parent_write_pause_threshold;
    uint32_t parent_write_resume_threshold;
    uint32_t parent_write_limit;
    uint32_t detached_buffer_limit;
    uint32_t detached_child_limit;
    uint32_t max_children;
    uint32_t workers_count;
    bool     log_main_line_stats;

    line_t                  **fixed_parent_lines;

    muxclient_worker_state_t worker_states[];
} muxclient_tstate_t;

typedef enum muxclient_child_close_state_e
{
    kMuxClientChildCloseOpen = 0,
    kMuxClientChildClosePeerDraining,
    kMuxClientChildCloseParentGonePending,
    kMuxClientChildCloseParentGoneDraining,
    kMuxClientChildCloseLocalPending,
} muxclient_child_close_state_t;

typedef enum muxclient_child_drain_result_e
{
    kMuxClientChildDrainBlocked = 0,
    kMuxClientChildDrainReadyToFinish,
    kMuxClientChildDrainParentGone,
} muxclient_child_drain_result_t;

struct muxclient_lstate_s
{
    line_t *l;           // the line this state is associated with
    tunnel_t *t;

    struct muxclient_lstate_s *parent;             // the parent  f is_child is true
    struct muxclient_lstate_s *child_prev;         // previous child in the parent connection
    struct muxclient_lstate_s *child_next;         // next child in the parent connection
    mux_child_flow_t              child_flow;
    tunnel_feedback_t             startup;
    mux_pressure_reactive_t      *pressure;
    mux_deferred_close_t          deferred_close;
    buffer_queue_t                pending_child_data; // decoded chunks parked for startup, pressure or a worker turn
    uint64_t  creation_epoch;             // monotonic creation time in milliseconds, used for timer mode
    mux_cid_t connection_id;              // unique connection id, used for multiplexing
    muxclient_child_close_state_t close_state; // child: monotonic ordered-close/drain state
    uint32_t children_count; // number of children in the parent connection, used for concurrency mode counter
    muxclient_parent_state_t *parent_state;         // parent-only CID index
    bool                      is_child : 1;         // immutable line role: this line is a Mux child
    bool                      paused : 1;           // child: local child write side is paused
    bool                      flow_paused_sent : 1; // child: FlowPause was sent to the peer for this cid
    bool parent_finishing : 1;                      // parent: main FIN is being handled, suppress parent writes
    bool                      open_frame_submitted : 1; // child: Open has entered ordered parent output for this cid
    bool                      opening_pause_pending : 1; // reconcile destination pressure after the first write
    bool                      selection_retired : 1;    // Never selected for another child, in any mode.
};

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
    kMuxChildBufferQueueCap               = 8,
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

void muxclientTunnelUpStreamInit(tunnel_t *t, line_t *l);
void muxclientTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void muxclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void muxclientTunnelUpStreamPause(tunnel_t *t, line_t *l);
void muxclientTunnelUpStreamResume(tunnel_t *t, line_t *l);

void muxclientTunnelDownStreamEst(tunnel_t *t, line_t *l);
void muxclientTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void muxclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void muxclientTunnelDownStreamPause(tunnel_t *t, line_t *l);
void muxclientTunnelDownStreamResume(tunnel_t *t, line_t *l);

void muxclientLinestateInitialize(tunnel_t *t, muxclient_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id);
void muxclientLinestateDestroy(muxclient_lstate_t *ls);
void                 muxclientReleaseChild(tunnel_t *t, line_t *child_l);
mux_credit_parent_t *muxclientCreateCredit(tunnel_t *t, muxclient_lstate_t *parent);

/* Entry guards live in the public flow callbacks. Both Payload adapters take
 * ownership. A null receive buffer reparses the retained carrier suffix. */
void muxclientReactiveSend(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, sbuf_t *buf);
void muxclientReactiveReceive(tunnel_t *t, line_t *parent_l, sbuf_t *buf);
bool muxclientReactiveSendClose(tunnel_t *t, line_t *parent_l, mux_cid_t cid, bool open_submitted);
void muxclientReactiveDrain(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent);

bool    muxclientCheckConnectionIsExhausted(muxclient_tstate_t *ts, muxclient_lstate_t *ls);
void    muxclientForgetParentSelection(muxclient_tstate_t *ts, wid_t wid, line_t *parent_l);
/* Only from child Init, so a new carrier's Init waits for the child to join. */
line_t *muxclientGetParentLineForNewChild(tunnel_t *t, line_t *child_l);
void    muxclientScheduleParentStatsLog(tunnel_t *t, line_t *parent_l);

void                muxclientJoinConnection(muxclient_lstate_t *parent, muxclient_lstate_t *child);
void                muxclientLeaveConnection(muxclient_lstate_t *child);
muxclient_lstate_t *muxclientFindChildByConnectionId(muxclient_lstate_t *parent, mux_cid_t cid);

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
bool muxclientSendControlFrame(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls, line_t *child_l,
                               mux_cid_t cid, uint8_t flag);
bool muxclientReactiveSendPause(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls, line_t *child_l,
                                muxclient_lstate_t *child_ls);
void muxclientReconcileOpeningPause(tunnel_t *t, muxclient_lstate_t *child);
/* Releases queue charges and owned buffers without invoking callbacks. */
void muxclientReleaseParentInputForChildClose(muxclient_lstate_t *parent_ls, muxclient_lstate_t *child_ls);
bool muxclientPauseChildSource(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child_ls, bool peer_flow,
                               bool parent_write);
bool muxclientResumeChildSource(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child_ls, bool peer_flow,
                                bool parent_write);
bool muxclientQueueChildPayload(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                                muxclient_lstate_t *child_ls, sbuf_t *buf);
bool muxclientWaitForChildFeedback(tunnel_t *t, muxclient_lstate_t *child);
bool muxclientDeferOpenChildInput(tunnel_t *t, muxclient_lstate_t *child);
void muxclientSetDetachedPaused(tunnel_t *t, muxclient_lstate_t *child, bool paused);
void muxclientReactiveResumeInput(tunnel_t *t, muxclient_lstate_t *child);
muxclient_child_drain_result_t muxclientDrainAttachedChild(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls,
                                                           line_t *child_l, muxclient_lstate_t *child_ls);
/* For a resumed child whose queue drained, parse the Data body the parent stream kept for it. */
void muxclientDeliverKeptChildData(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child_ls);
muxclient_child_drain_result_t muxclientDrainDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls);
bool muxclientBeginPeerCloseDrain(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                                  muxclient_lstate_t *child_ls);
bool muxclientAdvancePeerClose(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                               muxclient_lstate_t *child_ls);
void muxclientFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls);
void muxclientAbortDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, bool notify_child_prev);
/* Cancel any queued notification and settle an unlinked child. */
void muxclientFinishPendingChild(tunnel_t *t, muxclient_lstate_t *child_ls, bool notify_child_prev);
void muxclientHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_next);

void muxclientRegisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls);
void muxclientUnregisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls);
void muxclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

/* Takes buf on every result. True proves only the parent survives; callers that
 * continue using a child must hold and check that child's reference separately.
 * publish_child/flag publish wire state after admission, before any callback. */
bool muxclientSendParentOutput(tunnel_t *t, line_t *parent_l, sbuf_t *buf, muxclient_lstate_t *publish_child,
                               uint8_t flag);
void muxclientDrainParentOutput(tunnel_t *t, line_t *parent_l);

bool muxclientSendSpliceBatch(tunnel_t *t, line_t *parent_l, sbuf_t *input, muxclient_lstate_t *child);

bool muxclientEnforceParentReceiveLimit(tunnel_t *t, line_t *parent_l);

/* Complete deferred producer permission after Init/Est; caller holds the child. */
void muxclientChildSourceStarted(void *userdata);
