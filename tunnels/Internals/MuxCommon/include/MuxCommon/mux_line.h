#pragma once

#include "MuxCommon/credit/parent.h"
#include "MuxCommon/mux_deferred_close.h"
#include "MuxCommon/mux_settings.h"
#include "MuxCommon/reactive/encode.h"
#include "MuxCommon/reactive/pressure.h"
#include "MuxCommon/reactive/retention.h"
#include "tunnel_progress.h"

typedef struct mux_line_s mux_line_t;
typedef struct mux_writer_wait_s mux_writer_wait_t;

#define i_type mux_child_map_t
#define i_key  mux_cid_t
#define i_val  mux_line_t *
#include "stc/hmap.h"
#undef i_val
#undef i_key
#undef i_type

typedef enum
{
    kMuxChildCloseOpen,
    kMuxChildClosePeerDraining,
    kMuxChildCloseParentGonePending,
    kMuxChildCloseParentGoneDraining,
    kMuxChildCloseLocalPending,
} mux_child_close_state_t;

typedef enum
{
    kMuxChildDrainBlocked,
    kMuxChildDrainReadyToFinish,
} mux_child_drain_result_t;

/* The two endpoints use the same queues and pumps. Only the endpoint
 * knows how to retire its own lines and schedule sibling notifications. */
typedef struct mux_role_s
{
    mux_orientation_t orientation;
    void (*set_blocked)(tunnel_t *, mux_line_t *child, bool blocked);
    void (*defer)(tunnel_t *, mux_line_t *child);
    void (*loss)(tunnel_t *, line_t *parent, bool notify);
    void (*open)(tunnel_t *, line_t *parent, mux_cid_t); // Server only.
    void (*activity)(tunnel_t *, line_t *child);
    void (*release_slot)(tunnel_t *);                          // Server service survives its retired endpoint.
    void (*pong)(tunnel_t *, line_t *parent, mux_cid_t token); // Client only.
    void (*idle)(tunnel_t *, line_t *parent);
} mux_role_t;

typedef struct muxserver_rejection_bucket_s
{
    uint64_t last_refill_ms;
    uint32_t tokens;
} muxserver_rejection_bucket_t;

typedef struct mux_parent_state_s
{
    const mux_limits_t    *limits;
    mux_deferred_closes_t *deferred;
    mux_credit_parent_t   *credit;
    mux_hold_list_t        local_holds;
    mux_parent_output_t    output;
    mux_pressure_t         pressure;
    buffer_budget_t        packed_budget; // Credit Mux only.
    mux_receive_group_t   *receive;       // Reactive Mux only.
    size_t                 assembly_charge;
    tunnel_drain_t         parser;
    wloop_deferred_t       continuation;
    mux_writer_wait_t     *writer_head, *writer_tail;
    bool                   keepalive;
    bool                   receive_finishing;
    uint64_t               memory_charge;
    mux_child_map_t        child_map;
    mux_frame_t            read_frame; // Parsed once, before incremental body deliveries.
    mux_length_t           read_remaining;
    mux_length_t           read_observed; // Retained body bytes already counted as service idle activity.
    bool                   reading_frame : 1;
    bool                   discard_frame : 1;

    // Server admission.
    muxserver_rejection_bucket_t rejection_bucket;

    // Client selection, inventory and health.
    line_t           **selection_slot;
    local_idle_item_t *ping_item, *pong_deadline_item;
    mux_line_t        *owner_prev, *owner_next;
    uint64_t           selection_id, ping_sent_at_ms, next_ping_at_ms;
    uint32_t           ping_token;
    bool               transport_established : 1;
    bool               awaiting_pong : 1;
    bool               peer_keepalive : 1;
    bool               stall_retired : 1;
    bool               owned : 1;
} mux_parent_state_t;

struct mux_line_s
{
    tunnel_t                *t;
    line_t                  *l;
    const mux_role_t        *role;
    mux_line_t              *parent;
    mux_line_t              *child_prev, *child_next;
    mux_parent_state_t      *parent_state;
    mux_child_flow_t         child_flow;
    mux_pressure_reactive_t *pressure;
    mux_deferred_close_t     deferred_close;
    buffer_queue_t           packed; // Credit Mux only.
    mux_receive_binding_t   *binding;
    mux_writer_wait_t       *writer;
    mux_line_t              *detached_prev, *detached_next;
    local_idle_item_t       *child_idle_item;
    uint64_t                creation_epoch;
    mux_cid_t               connection_id;
    mux_child_close_state_t close_state;
    uint32_t                children_count;
    bool                    is_child : 1;
    bool                     detached_blocked : 1; // Packed Credit child owns a blocked quota entry.
    bool                    flow_paused_sent : 1;
    bool                    parent_finishing : 1;
    bool                     open_frame_submitted : 1;
    bool                    selection_retired : 1;
    bool                    first_data_delivered : 1;
    bool                    detached_registered : 1;
    bool                    child_slot_reserved : 1;
    bool                    child_has_payload_activity : 1;
};

static inline bool muxToCarrierUpstream(const mux_line_t *parent)
{
    return parent->role->orientation == kMuxChildrenTowardPrev;
}

/* The caller retains the carrier across any callback. */
static inline mux_line_t *muxOutputParent(tunnel_t *t, line_t *carrier)
{
    if (! lineCanStartWork(carrier, t))
        return NULL;
    mux_line_t *parent = lineGetState(carrier, t);
    return parent->parent_finishing || ! tunnelCanSend(t, carrier, muxToCarrierUpstream(parent)) ? NULL : parent;
}

static inline bool muxParentActive(tunnel_t *t, line_t *carrier)
{
    mux_line_t *parent = muxOutputParent(t, carrier);
    return parent && ! parent->parent_state->deferred->quiesced;
}

/* The endpoint fills identity and role first. A NULL generation counter
 * leaves optional per-line statistics unallocated. */
void muxInitLine(mux_line_t *ls, const mux_limits_t *limits, mux_memory_budget_t *budget,
                 mux_deferred_closes_t *deferred, mux_reactive_worker_t *worker, bool credit, bool keepalive,
                 uint64_t *generation);
void muxInitCredit(mux_line_t *parent, mux_credit_worker_t *worker, mux_memory_budget_t *budget, bool keepalive,
                   bool adaptive);
void muxDestroyLine(mux_line_t *ls, mux_memory_budget_t *budget);
void muxProtocolProgress(tunnel_t *t, line_t *line);

void                 muxIndexChild(mux_line_t *parent, mux_line_t *child);
WW_MUST_USE bool     muxJoinConnection(mux_line_t *parent, mux_line_t *child);
buffer_budget_cost_t muxChildQueueUsage(const mux_parent_state_t *state);
// Parent loss preserves decoded input for the detached drain. Child
// retirement also settles its Credit session and releases the input FIFO.
void        muxLeaveConnection(mux_line_t *child);
void        muxCleanupAssociation(mux_line_t *child, line_cleanup_reason_t reason);
mux_line_t *muxFindChildByConnectionId(mux_line_t *parent, mux_cid_t cid);

void muxWatchChild(mux_line_t *child);
void muxWaitForConsumer(mux_line_t *child, bool upstream);
void muxReactivePeerPressure(mux_line_t *child, bool paused);

/* A blocked write leaves the child item in WW for a retry or deferred Finish. */
input_result_t muxReactiveWrite(mux_line_t *child, input_t *input);

/* A local handoff takes ownership on every outcome. */
void muxReactiveSend(mux_line_t *child, sbuf_t *buf, const mux_encoding_t *geometry);
bool muxReactiveSendClose(tunnel_t *t, line_t *carrier, mux_cid_t cid, bool open_submitted);
bool muxSendParentOutput(tunnel_t *t, line_t *carrier, sbuf_t *buf, mux_line_t *child, uint8_t flag);
bool muxSendControlFrame(tunnel_t *t, line_t *carrier, mux_line_t *parent, line_t *child, mux_cid_t cid, uint8_t flag);
void muxReactiveObserve(mux_line_t *child);
void muxReactiveSyncSource(mux_line_t *child);
void muxReactiveWakeWriter(mux_line_t *parent);
void muxReactiveForgetWriter(mux_line_t *child);
void muxReactiveFinishChild(mux_line_t *child);
bool muxReactiveBindOutput(mux_line_t *parent, mux_memory_budget_t *budget);
void muxReactiveUnlinkOutput(mux_parent_output_t *output);
void muxReactiveDeliver(mux_line_t *parent, sbuf_t *buf);
void muxReactiveWireProgress(mux_line_t *child);
void muxReactiveFinishTurn(mux_line_t *child);
void muxReactiveDrain(tunnel_t *t, line_t *carrier);

/* Reactive child ownership remains with WW until delivery or cancellation. */
bool muxReactiveBind(mux_line_t *parent, mux_line_t *child);
void muxReactiveUnlink(mux_line_t *child);
void muxReactiveDetachParent(mux_line_t *parent);
void muxReactiveCloseChild(mux_line_t *child);
input_result_t muxReactiveReceive(mux_line_t *parent, stream_input_t *stream);
void muxReactiveFinishInput(mux_line_t *parent);
void muxReactiveReleaseInput(mux_parent_state_t *state);
bool muxReactiveHasPendingData(const mux_line_t *child);
void muxReactiveRevisit(mux_line_t *child, bool upstream);

/* After muxMemoryDetachQueues(), detach each Credit child before notifying
 * any sibling. Only a surviving queue needs rebinding for the drain. */
WW_MUST_USE bool         muxDetachCreditChild(mux_line_t *child, mux_memory_budget_t *budget);
/* Recheck the reader before each detached turn. Return on false after a close or Abort request. */
WW_MUST_USE bool         muxBeginCreditDrain(mux_line_t *child, bool stopping);
mux_child_drain_result_t muxDrainPacked(mux_line_t *child, mux_memory_budget_t *budget);
