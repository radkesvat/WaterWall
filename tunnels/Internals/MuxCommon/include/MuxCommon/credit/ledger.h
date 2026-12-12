#pragma once

#include "wwapi.h"

enum
{
    kMuxCreditFloor          = 16U * 1024U,
    kMuxCreditAssemblyMargin = 64U * 1024U
};

/** Host-order receive offer. Each direction keeps its own byte limits. */
typedef struct
{
    uint32_t slots;
    uint32_t floor;
    uint32_t child;
    uint32_t parent;
} mux_credit_params_t;

/** Owner-local state for one direction of one parent. The caller limits the
 * number of simultaneous records (including closing records) to limits.slots. */
typedef struct
{
    mux_credit_params_t limits;
    uint32_t            shared_capacity;
    uint32_t            shared_used;
} mux_credit_pool_t;

/** Initially zero. At the sender, count admitted DATA and peer RELEASE.
 * The receiver mirrors this with declared DATA and published RELEASE.
 * Arrival and downstream handoff alone do not change this ledger. */
typedef struct
{
    uint64_t committed;
    uint64_t released;
} mux_credit_t;

/** Local sender policy. A nonzero checkpoint names an admitted byte offset
 * awaiting RELEASE. Once drained, the same clock records the start of idle. */
typedef struct
{
    uint64_t checkpoint;
    uint64_t since_ms;
    uint32_t size;
    bool     full;
    bool     refilled;
    bool     stalled;
} mux_window_t;

uint32_t muxWindowInitial(const mux_credit_params_t *limits);
/** Adaptive only. Start a new burst after a fully drained idle interval. */
void muxWindowRestart(mux_window_t *window, uint32_t initial, uint64_t now_ms);
/** Observe DATA immediately after admission and progress after a valid,
 * advancing RELEASE. Pending means this CID has an unsent suffix. */
void muxWindowAdmit(mux_window_t *window, const mux_credit_t *tx, uint64_t now_ms);
void muxWindowProgress(mux_window_t *window, const mux_credit_t *tx, uint32_t hard, bool pending, uint64_t now_ms);
/** Call once per distinct peer FlowPause, never for transport pressure. */
void muxWindowPause(mux_window_t *window, uint32_t initial);

WW_EXPORT bool muxCreditValidate(const mux_credit_params_t *limits);

/** Minimum inclusive queue budgets in bytes, for reporting rejected settings.
 * Results wider than local settings or the wire remain useful diagnostics. */
WW_EXPORT bool muxCreditMinimums(uint32_t slots, uint16_t padding, uint64_t *child_min, uint64_t *parent_min);

/** Use the finalized padding of the dedicated packed buffers. No allocations.
 * On failure leave the output unchanged, including for an unlimited parent. */
WW_EXPORT bool muxCreditGeometry(uint32_t slots, size_t child_limit, size_t parent_limit, uint16_t padding,
                                 mux_credit_params_t *limits);

/** Validate the original offer before reducing its slot count to the negotiated minimum. */
WW_EXPORT bool muxCreditInit(mux_credit_pool_t *pool, const mux_credit_params_t *limits, uint32_t negotiated_slots);

/** A smaller working window can stop new admissions without revoking debt.
 * Use the hard child limit as the window when validating an incoming header. */
WW_EXPORT uint32_t muxCreditAvailable(const mux_credit_pool_t *pool, const mux_credit_t *credit, uint32_t window);

/** Debit an entire proposed payload or leave both records unchanged. */
WW_EXPORT bool muxCreditCommit(mux_credit_pool_t *pool, mux_credit_t *credit, uint32_t window, uint32_t n);

/** Advance a cumulative offset. An equal offset is idempotent. A decrease or
 * an offset beyond committed is rejected without changing either record. */
WW_EXPORT bool muxCreditRelease(mux_credit_pool_t *pool, mux_credit_t *credit, uint64_t offset);
