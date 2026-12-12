#pragma once

#include "MuxCommon/mux_parent_output.h"
#include "MuxCommon/mux_wire.h"

/* Optional owner-local diagnostics. The serial numbers match requests to
 * ordered handoffs even when a queued control outlives its application line.
 * Generation is per instance and worker. Cross-endpoint comparisons require
 * matching those parents (one fixed parent in the pressure fixture). */
typedef struct mux_pressure_queue_s
{
    size_t bytes;
    size_t charge;
    size_t items;
} mux_pressure_queue_t;

typedef struct mux_pressure_s
{
    const mux_parent_output_t *output;  // NULL when logging is disabled.
    const buffer_budget_t     *staging; // Borrowed from this parent's Credit Mux session table.
    buffer_budget_cost_t       peak_stage;
    size_t                     largest_commit;
    uint64_t                   canceled_bytes;
    uint64_t                   blocked_us, last_change_us;
    uint32_t                   blocked;
    uint32_t                   peak_window;
    uint64_t                   generation;
    uint64_t                   requested, handed;
    mux_pressure_queue_t       peak_child, peak_output;
    size_t                     pending_controls, peak_controls;
    wid_t                      wid;
    bool                       client;
} mux_pressure_t;

typedef struct mux_pressure_child_s
{
    mux_pressure_queue_t peak;
    uint64_t             request_us, request_offset;
    uint64_t             local_ordinal, peer_ordinal;
    bool                 credit_blocked;
} mux_pressure_child_t;

void muxPressureQueue(mux_pressure_t *p, mux_pressure_child_t *child, const buffer_queue_t *queue);
void muxPressureOutput(mux_pressure_t *p);
void muxPressureFeedback(mux_pressure_t *p, bool added);
/* Record staging growth and explicit cancellations. The aggregate budget
 * remains live through the last periodic statistics callback. */
void               muxPressureStage(mux_pressure_t *p, const buffer_budget_t *staging, size_t canceled_bytes);
void               muxPressureBlocked(mux_pressure_t *p, mux_pressure_child_t *child, bool blocked);
static inline void muxPressureCommit(mux_pressure_t *p, size_t bytes)
{
    if (p && p->output && p->largest_commit < bytes)
        p->largest_commit = bytes;
}

void muxPressureRequest(mux_pressure_t *p, mux_pressure_child_t *child, uint64_t decoded, bool paused);
void muxPressureLocal(mux_pressure_t *p, mux_pressure_child_t *child, mux_cid_t cid, uint8_t flag, uint64_t decoded,
                      const buffer_queue_t *queue, const mux_parent_output_t *output);
void muxPressurePeer(mux_pressure_t *p, mux_pressure_child_t *child, mux_cid_t cid, uint8_t flag, uint64_t committed);
void muxPressureHandoff(mux_pressure_t *p, mux_cid_t cid);
void muxPressureStats(const mux_pressure_t *p);
