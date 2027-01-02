#pragma once

/*
 * Owns the dispatch slots, per-worker line pools and optional packet lines
 * for one group of tunnels. Slot order is independent of route order.
 */

#include "wlibc.h"

#include "generic_pool.h"
#include "worker.h"

typedef struct tunnel_s tunnel_t;
typedef struct line_s   line_t;

enum
{
    kMaxChainLen = 256
};

typedef enum
{
    kSCBlocked,
    kSCRequiredBytes,
    kSCSuccessNoData,
    kSCSuccess

} splice_retcode_t;

typedef enum tunnel_layer_side_e
{
    kTunnelLayerSidePrev = 0,
    kTunnelLayerSideNext = 1

} tunnel_layer_side_t;

typedef enum tunnel_layer_relation_kind_e
{
    kTunnelLayerRelationSame     = 1,
    kTunnelLayerRelationOpposite = 2

} tunnel_layer_relation_kind_t;

typedef struct tunnel_layer_relation_registration_s
{
    tunnel_t                    *left_tunnel;
    tunnel_layer_side_t          left_side;
    tunnel_t                    *right_tunnel;
    tunnel_layer_side_t          right_side;
    tunnel_layer_relation_kind_t kind;

} tunnel_layer_relation_registration_t;

enum
{
    kMaxLayerRelations = (kMaxChainLen * 2)
};

typedef struct tunnel_array_s
{
    uint16_t  len;
    tunnel_t *tuns[kMaxChainLen];

} tunnel_array_t;

typedef struct tunnel_chain_s
{
    tunnel_array_t                       tunnels;
    uint16_t                             sum_padding_left;
    uint16_t                             input_padding; // Worker headroom used for the last construction check.
    uint32_t                             sum_line_state_size;
    size_t                               input_data_limit; // Shared by both directions, excludes the control reserve.
    wid_t                                workers_count;
    bool                                 contains_packet_node : 1;
    bool                                 prefer_large_tcp_buffers : 1;
    bool                                 layer_solution_ready : 1;
    bool                                 finalized : 1;
    bool                                 started : 1;
    bool                                 supports_splice : 1; // Finalized splice eligibility.
    uint16_t                             layer_relations_count;
    tunnel_layer_relation_registration_t layer_relations[kMaxLayerRelations];
    uint8_t                              resolved_prev_layer[kMaxChainLen];
    uint8_t                              resolved_next_layer[kMaxChainLen];
    line_t                             **packet_lines;
    master_pool_t                       *masterpool_line_pool;
    generic_pool_t                      *line_pools[];

} tunnel_chain_t;

/**
 * @brief Add one raw left-padding requirement without narrowing or alignment overflow.
 *
 * The returned sum remains unaligned; it is guaranteed that the buffer pool's
 * 32-byte alignment can still represent it as uint16_t.
 */
static inline bool tunnelchainTryAddPadding(uint16_t current, uint16_t additional, uint16_t *sum)
{
    const uint32_t wide_sum    = (uint32_t) current + (uint32_t) additional;
    const uint32_t aligned_sum = (wide_sum + 31U) & ~UINT32_C(31);
    if (sum == NULL || wide_sum > UINT16_MAX || aligned_sum > UINT16_MAX)
    {
        return false;
    }

    *sum = (uint16_t) wide_sum;
    return true;
}

/**
 * Compute the complete cache-line-rounded generic-pool item size for one line.
 *
 * Line-state offsets and generic-pool item sizes are intentionally 32-bit.
 * The slot count covers every indexed tunnel, including stateless helpers
 * and unselected branches. Include the host slots, protocol reservations,
 * cache rounding and the aligned allocator's overhead in the representability check.
 */
bool tunnelchainTryComputeLineItemSize(uint32_t aggregate_lstate_size, uint16_t slot_count, uint32_t *item_size);

/**
 * @brief Allocate a new empty tunnel chain for all workers.
 *
 * @param workers_count Total worker count.
 * @return tunnel_chain_t* Allocated chain instance.
 */
tunnel_chain_t *tunnelchainCreate(wid_t workers_count);

/* Startup only. Size possible paths before publication. A later configuration
 * can increase worker padding, so check the final geometry before any hook
 * can create a normal line. Existing lines never change their limits. */
WW_MUST_USE bool tunnelchainPrepareInputBudget(tunnel_chain_t *tc);

/**
 * @brief Finalize chain memory layout, create worker line pools, and determine splice support.
 *
 * Call after validation. Splice support includes every helper and branch.
 * Packet chains and builds without WW_HAVE_SPLICE always leave it disabled.
 *
 * @param tc Chain instance.
 */
bool tunnelchainFinalize(tunnel_chain_t *tc);

/**
 * @brief Destroy a chain and release all worker line resources.
 *
 * Only this operation can end a worker packet line. Stop producers and
 * settle all worker operations, notifications and references first.
 * A finalized chain owns its packet lines even if Init never ran.
 *
 * @param tc Chain instance.
 */
void tunnelchainDestroy(tunnel_chain_t *tc);

/**
 * @brief Append a tunnel to a tunnel array.
 *
 * @param tc Target tunnel array.
 * @param t Tunnel instance to append.
 */
void tunnelarrayInsert(tunnel_array_t *tc, tunnel_t *t);

/* Assign the next dispatch index and protocol offset, checking aggregate
 * capacity before committing the member. Used before solving by the builder and fixtures. */
bool tunnelchainInsert(tunnel_chain_t *chain, tunnel_t *t);

/**
 * @brief Return per-worker line pools used by this chain.
 *
 * @param tc Chain instance.
 * @return generic_pool_t** Array indexed by worker id.
 */
static inline generic_pool_t **tunnelchainGetLinePools(tunnel_chain_t *tc)
{
    return tc->line_pools;
}

/**
 * @brief Return the line pool assigned to a specific worker.
 *
 * @param tc Chain instance.
 * @param wid Worker id.
 * @return generic_pool_t* Worker-specific line pool.
 */
static inline generic_pool_t *tunnelchainGetWorkerLinePool(tunnel_chain_t *tc, wid_t wid)
{
    return tc->line_pools[wid];
}

/**
 * @brief Read the published packet-line pointer without inspecting the line.
 *
 * @param tc Finalized chain.
 * @param wid Valid worker index in this chain.
 * @return The worker packet line, or NULL on a stream-only chain.
 */
static inline line_t *tunnelchainGetWorkerPacketLine(tunnel_chain_t *tc, wid_t wid)
{
    return tc->packet_lines[wid];
}

typedef enum packet_line_requirement_e
{
    kPacketLineOptional, // A stream-only chain has an empty slot.
    kPacketLineRequired
} packet_line_requirement_t;

/* Lifecycle lookup with owner or exclusive access. Check the slot against
 * the finalized chain's own geometry, even after the worker registry is gone.
 * Only an optional lookup on a stream-only chain may return NULL. */
line_t *tunnelchainCheckedPacketLine(const tunnel_chain_t *tc, wid_t wid, packet_line_requirement_t requirement);

/**
 * @brief Check whether a line is one of this chain's persistent worker packet lines.
 *
 * Packet lines are owned by the chain and destroyed only by tunnelchainDestroy(),
 * so they are excluded from the owned-normal-line Finish postcondition. A handler
 * that can receive both a packet line and a normal line must branch on this
 * before any cleanup.
 *
 * @param tc Chain instance, may be NULL.
 * @param l Line to classify, may be NULL.
 * @return true The line is one of this chain's worker packet lines.
 * @return false The line is a normal line, or the chain has no packet lines.
 */
bool tunnelchainIsWorkerPacketLine(tunnel_chain_t *tc, const line_t *l);

/**
 * @brief Check whether chain finalization is complete.
 *
 * @param tc Chain instance.
 * @return true Chain has been finalized.
 * @return false Chain is still mutable.
 */
static inline bool tunnelchainIsFinalized(tunnel_chain_t *tc)
{
    return tc->finalized;
}

/**
 * @brief Return the cached solved previous edge domain for a tunnel.
 *
 * The cache is final during onValidateTopology and every later lifecycle callback.
 *
 * @param tc Chain instance.
 * @param index Tunnel index in chain->tunnels.
 * @return uint8_t Solved layer domain bitmask (node_layer_domain_t).
 */
static inline uint8_t tunnelchainGetResolvedPrevLayer(const tunnel_chain_t *tc, uint16_t index)
{
    assert(tc != NULL);
    assert(index < kMaxChainLen);
    return tc->resolved_prev_layer[index];
}

/**
 * @brief Return the cached solved next edge domain for a tunnel.
 *
 * The cache is final during onValidateTopology and every later lifecycle callback.
 *
 * @param tc Chain instance.
 * @param index Tunnel index in chain->tunnels.
 * @return uint8_t Solved layer domain bitmask (node_layer_domain_t).
 */
static inline uint8_t tunnelchainGetResolvedNextLayer(const tunnel_chain_t *tc, uint16_t index)
{
    assert(tc != NULL);
    assert(index < kMaxChainLen);
    return tc->resolved_next_layer[index];
}

/**
 * @brief Register a logical layer relationship between two tunnel sides in a chain.
 *
 * @param chain Target chain before solving and finalization.
 * @param left First tunnel in relationship.
 * @param left_side Side of first tunnel (prev or next).
 * @param right Second tunnel in relationship.
 * @param right_side Side of second tunnel (prev or next).
 * @param kind Relationship kind (Same or Opposite).
 * @return true Successfully registered or already registered.
 * @return false Registration failed (solved or finalized chain, invalid argument, capacity overflow).
 */
bool tunnelchainRegisterLayerRelation(
    tunnel_chain_t              *chain,
    tunnel_t                    *left,
    tunnel_layer_side_t          left_side,
    tunnel_t                    *right,
    tunnel_layer_side_t          right_side,
    tunnel_layer_relation_kind_t kind);
