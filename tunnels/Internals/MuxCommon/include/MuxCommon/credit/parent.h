#pragma once

#include "MuxCommon/credit/wire.h"
#include "MuxCommon/mux_child_flow.h"
#include "MuxCommon/mux_deferred_close.h"
#include "MuxCommon/mux_limits.h"
#include "MuxCommon/mux_memory.h"
#include "MuxCommon/mux_pressure.h"

typedef struct mux_credit_parent_s mux_credit_parent_t;

/* Each worker owns the packed queues that survive carrier loss, including
 * writable children waiting for their first turn. Only paused children
 * consume blocked quota. */
typedef struct
{
    buffer_budget_t       budget;
    size_t                blocked_count;
    size_t                blocked_charge;
    const mux_limits_t   *limits;
    mux_memory_budget_t  *memory;
    mux_deferred_closes_t closes;
} mux_detached_t;

/* Initialize the detached budget in the node's zeroed worker state. One
 * timer covers batching, negotiation and close deadlines for all parents. */
typedef struct mux_credit_worker_s
{
    mux_credit_parent_t *parents;
    mux_credit_parent_t *due_head, *due_tail;
    wtimer_t            *timer;
    uint64_t             deadline;
    mux_detached_t       detached;
} mux_credit_worker_t;

typedef struct mux_credit_config_s
{
    mux_credit_worker_t *worker;
    mux_memory_budget_t *memory_budget; // Optional. Owns write_limit until the last pump unwinds.
    mux_parent_output_t *output;
    mux_pressure_t      *pressure;
    mux_orientation_t    orientation;
    uint32_t             slots, child_limit, resume_threshold, parent_limit, write_limit;
    bool                 keepalive;
    bool                 adaptive_window; // Local sender only. The peer always validates against H.

    /* Synchronous wrapper operations. open must call muxCreditAttach before
     * outward Init. Returning without attaching rejects that Open. close
     * settles a live association using the wrapper's normal local close
     * path (including muxCreditDetach and notification to the child). */
    void (*open)(tunnel_t *, line_t *parent, mux_cid_t);
    void (*close)(tunnel_t *, line_t *child, bool failed);
    void (*loss)(tunnel_t *, line_t *parent);
    void (*activity)(tunnel_t *, line_t *child);               // Optional server idle refresh.
    void (*pong)(tunnel_t *, line_t *parent, mux_cid_t token); // Optional client acknowledgement.
    void (*idle)(tunnel_t *, line_t *parent);                  // Optional retirement check after last session.
} mux_credit_config_t;

/** Check all finalized pool paddings during onPrepare. */
void muxCreditPrepareConfig(uint32_t slots, uint32_t child_limit, uint32_t parent_limit, uint32_t write_limit);

bool muxCreditValidateConfig(uint32_t slots, uint32_t child_limit, uint32_t parent_limit, uint32_t write_limit,
                             uint16_t padding);
mux_credit_parent_t *muxCreditCreate(tunnel_t *t, line_t *parent, const mux_credit_config_t *config);
void                 muxCreditDestroy(mux_credit_parent_t *credit);
void                 muxCreditQuiesce(mux_credit_worker_t *worker);
void                 muxDetachedInit(mux_detached_t *detached, const mux_limits_t *limits, mux_memory_budget_t *memory);
void                 muxDetachedCheck(const mux_detached_t *detached);

/* Server only, after its owned children drain. Borrowed carrier lines
 * can remain until their source's worker stop hook runs. */
void     muxCreditDrainSessions(mux_credit_worker_t *worker);
bool     muxCreditReady(const mux_credit_parent_t *credit);
bool     muxCreditCanAttach(const mux_credit_parent_t *credit);
uint32_t muxCreditCount(const mux_credit_parent_t *credit);
size_t   muxCreditClosingCount(const mux_credit_parent_t *credit);
/* At parent loss, does this CID still owe part of an incoming DATA body? */
bool muxCreditHasIncompleteData(const mux_credit_parent_t *credit, mux_cid_t cid);

/* No callbacks. Attach after join before Est/Init. Detach before clearing
 * the child's state (not needed during parent loss). reset only for local
 * refusals/expiry. Call muxCreditPump after settling the line. */
void muxCreditAttach(mux_credit_parent_t *credit, mux_cid_t cid, line_t *child, mux_child_flow_t *flow,
                     buffer_queue_t *queue);
void muxCreditDetach(mux_credit_parent_t *credit, mux_cid_t cid, bool reset);

/* Each operation below can close either exact line. Only the carrier frame
 * can borrow and advance input. Start after carrier Init (client) or before Est (server). Output waits
 * resume the pump when the carrier can write again. */
void muxCreditStart(mux_credit_parent_t *credit);
void muxCreditPump(mux_credit_parent_t *credit);
input_result_t muxCreditReceive(mux_credit_parent_t *credit, stream_input_t *stream);
size_t         muxCreditAssemblyCharge(const mux_credit_parent_t *credit);
/* On received carrier Finish, after closing admission but before
 * detaching any child. Transfer complete residual input to live CIDs. */
void muxCreditFinishInput(mux_credit_parent_t *credit);
void muxCreditSend(mux_credit_parent_t *credit, mux_cid_t cid, sbuf_t *buf);
/* Route progress on the exact carrier or attached child to its pump. */
void muxCreditParentProgress(mux_credit_parent_t *credit);
void muxCreditChildProgress(mux_credit_parent_t *credit, mux_cid_t cid);
/* Observe pressure once the consumer edge exists. */
void muxCreditObserve(mux_credit_parent_t *credit, mux_cid_t cid);
