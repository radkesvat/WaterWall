#include "chain.h"

/*
 * Implements tunnel chain layout, finalization and teardown.
 */

#include "global_state.h"
#include "line.h"
#include "objects/node.h"
#include "tunnel_dispatch_internal.h"

#include "loggers/internal_logger.h"

size_t lineStateOffset(uint16_t slot_count)
{
    const size_t end = lineDispatchSlotOffset(slot_count) + slot_count * sizeof(line_dispatch_slot_t);
    return ALIGN2(end, kCpuLineCacheSize);
}

bool tunnelchainTryComputeLineItemSize(uint32_t aggregate_lstate_size, uint16_t slot_count, uint32_t *item_size)
{
    if (slot_count > kMaxChainLen || item_size == NULL)
        return false;
    const uint64_t mask  = (uint64_t) kCpuLineCacheSize - 1U;
    const uint64_t total = ((uint64_t) lineStateOffset(slot_count) + aggregate_lstate_size + mask) & ~mask;
    if (total > UINT32_MAX || ! memoryAlignedAllocationSizeIsRepresentable((size_t) total, kCpuLineCacheSize))
    {
        return false;
    }

    *item_size = (uint32_t) total;
    return true;
}

void tunnelarrayInsert(tunnel_array_t *tc, tunnel_t *t)
{
    if (tc->len >= kMaxChainLen)
    {
        LOGF("Tunnel chain exceeds the maximum of %d nodes per chain. Reduce the number of nodes.", kMaxChainLen);
        startupFailureRecord(1);
        return;
    }

    tc->tuns[tc->len++] = t;
}

bool tunnelchainInsert(tunnel_chain_t *tci, tunnel_t *t)
{
    assert(! tci->layer_solution_ready && ! tci->finalized);
    if (tci->tunnels.len >= kMaxChainLen)
    {
        LOGF("Tunnel chain exceeds the maximum of %d nodes per chain. Reduce the number of nodes.", kMaxChainLen);
        startupFailureRecord(1);
        return false;
    }

    uint16_t next_padding;
    if (UNLIKELY(
            ! tunnelchainTryAddPadding(tci->sum_padding_left, tunnelGetNode(t)->required_padding_left, &next_padding)))
    {
        LOGF("tunnelchainInsert: total left-padding size overflow");
        startupFailureRecord(1);
        return false;
    }

    uint32_t next_line_state_size;
    uint32_t line_item_size;
    if (UNLIKELY(t->lstate_size > UINT32_MAX - tci->sum_line_state_size))
    {
        LOGF("tunnelchainInsert: total line-state size overflow");
        startupFailureRecord(1);
        return false;
    }
    next_line_state_size = tci->sum_line_state_size + t->lstate_size;
    if (UNLIKELY(! tunnelchainTryComputeLineItemSize(next_line_state_size, tci->tunnels.len + 1U, &line_item_size)))
    {
        LOGF("tunnelchainInsert: complete line-pool item size exceeds uint32_t");
        startupFailureRecord(1);
        return false;
    }
    discard line_item_size;

    t->chain                              = tci;
    t->chain_index                        = tci->tunnels.len;
    t->lstate_offset                      = tci->sum_line_state_size;
    tci->tunnels.tuns[tci->tunnels.len++] = t;
    tci->sum_padding_left     = next_padding;
    tci->sum_line_state_size  = next_line_state_size;
    if ((tunnelGetNode(t)->flags & kNodeFlagPreferLargeTcpBuffers) != 0)
        tci->prefer_large_tcp_buffers = true;

    return true;
}

tunnel_chain_t *tunnelchainCreate(wid_t workers_count)
{
    const size_t    size = sizeof(tunnel_chain_t) + ((size_t) workers_count * sizeof(void *));
    tunnel_chain_t *tc   = memoryAllocateZero(size);
    tc->workers_count = workers_count;
    return tc;
}

static bool addInputRequirement(size_t bytes, uint16_t padding, size_t *charge)
{
    if (bytes == 0)
        return true;
    size_t       storage;
    const size_t event = tunnelQueuedEventSize();
    if (! tunnelInputRequiredCharge(bytes, padding, &storage) || storage > SIZE_MAX - event ||
        *charge > SIZE_MAX - storage - event)
        return false;
    *charge += storage + event;
    return true;
}

/* Either half of a configured edge suffices. A branch has only a prev,
 * a merge only a next. Storage-only relationships carry no input. */
static bool inputPathEdge(const tunnel_t *from, const tunnel_t *to)
{
    return from->next == to || to->prev == from;
}

/* A companion starts a fresh line with this slot's reply reader. An
 * ordinary handoff keeps the entire upstream path on the same line. */
static bool includeReplyReader(const tunnel_t *reader, uint16_t padding, size_t incoming, bool branch, size_t *largest)
{
    const bool separate = branch ? reader->separate_branch_lines : reader->separate_input_lines;
    size_t     path     = separate ? 0 : incoming;
    if (! addInputRequirement(reader->required_input_downstream, padding, &path))
        return false;
    *largest = max(*largest, path);
    return true;
}

static bool chainInputLimit(const tunnel_array_t *nodes, uint16_t padding, size_t *limit)
{
    bool gathers = false;
    for (uint16_t i = 0; i < nodes->len; ++i)
        if (nodes->tuns[i]->required_input_upstream || nodes->tuns[i]->required_input_downstream)
        {
            gathers = true;
            break;
        }
    if (! gathers)
    {
        *limit = kLinePayloadLimit;
        return true;
    }

    /* A line selects just one arm at a fork and has just one predecessor
     * at a merge. Propagate the largest predecessor total in path order,
     * independent of the order in which the builder assigned slots. */
    size_t   costs[kMaxChainLen]        = {0};
    uint16_t predecessors[kMaxChainLen] = {0}, ready[kMaxChainLen];
    uint16_t count                      = 0;
    for (uint16_t i = 0; i < nodes->len; ++i)
    {
        for (uint16_t j = 0; j < nodes->len; ++j)
            if (inputPathEdge(nodes->tuns[j], nodes->tuns[i]))
                ++predecessors[i];
        if (predecessors[i] == 0)
            ready[count++] = i;
    }

    size_t largest = 0;
    for (uint16_t cursor = 0; cursor < count; ++cursor)
    {
        const uint16_t  i      = ready[cursor];
        const tunnel_t *reader = nodes->tuns[i];
        if (! addInputRequirement(reader->required_input_upstream, padding, &costs[i]))
            return false;
        largest       = max(largest, costs[i]);
        bool terminal = true;
        for (uint16_t j = 0; j < nodes->len; ++j)
        {
            if (! inputPathEdge(reader, nodes->tuns[j]))
                continue;
            terminal          = false;
            const bool branch = reader->next != nodes->tuns[j];
            if (! includeReplyReader(reader, padding, costs[i], branch, &costs[j]))
                return false;
            if (--predecessors[j] == 0)
                ready[count++] = j;
        }
        if (terminal && ! includeReplyReader(reader, padding, costs[i], false, &largest))
            return false;
    }
    if (count != nodes->len)
        return false;

    /* One last ordinary handoff can straddle the end of a gathered
     * frame. Include its padded allocation while the reader extracts
     * that frame. Bounded prepends occupy the reserved headroom. */
    size_t capacity, incoming;
    if (! sbufTryComputeCapacity(kTunnelPayloadHandoffBytes, padding, &capacity) ||
        ! sbufTryComputeQueueCharge(capacity, &incoming) || largest > SIZE_MAX - incoming ||
        largest + incoming > SIZE_MAX - kLineControlReserve)
        return false;
    *limit = max((size_t) kLinePayloadLimit, largest + incoming);
    return true;
}

bool tunnelchainPrepareInputBudget(tunnel_chain_t *tc)
{
    assert(! tc->started);
    uint16_t padding = sbufAlignLeftPadding(tc->sum_padding_left);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
        padding = max(padding, bufferpoolGetLargeBufferPadding(getWorkerBufferPool(wid)));
    if (tc->input_data_limit && padding == tc->input_padding)
        return true;
    size_t limit;
    if (! chainInputLimit(&tc->tunnels, padding, &limit))
    {
        LOGF("TunnelChain: stream input requirements exceed supported storage geometry");
        startupFailureRecord(1);
        return false;
    }
    tc->input_padding    = padding;
    tc->input_data_limit = limit;
    return true;
}

bool tunnelchainFinalize(tunnel_chain_t *tc)
{
    uint32_t line_item_size;
    if (UNLIKELY(! tunnelchainTryComputeLineItemSize(tc->sum_line_state_size, tc->tunnels.len, &line_item_size)))
    {
        LOGF("tunnelchainFinalize: complete line-pool item size exceeds uint32_t");
        startupFailureRecord(1);
        return false;
    }

    if (! tunnelchainPrepareInputBudget(tc))
        return false;

    master_pool_t *master_pool = masterpoolCreateWithCapacity(2 * ((8) + GSTATE.ram_profile));
    if (UNLIKELY(master_pool == NULL))
    {
        LOGF("TunnelChain: failed to construct line master-pool metadata");
        startupFailureRecord(1);
        return false;
    }

    line_t **packet_lines = memoryAllocate(sizeof(*packet_lines) * tc->workers_count);

    for (wid_t i = 0; i < tc->workers_count; i++)
    {
        tc->line_pools[i] = genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(
            master_pool, line_item_size, (8) + GSTATE.ram_profile);

        if (UNLIKELY(tc->line_pools[i] == NULL))
        {
            for (wid_t cleanup = 0; cleanup < i; ++cleanup)
            {
                genericpoolDestroy(tc->line_pools[cleanup]);
                tc->line_pools[cleanup] = NULL;
            }
            memoryFree(packet_lines);
            masterpoolDestroy(master_pool);
            LOGF("TunnelChain: failed to construct line-pool metadata for worker %d", (int) i);
            startupFailureRecord(1);
            return false;
        }
    }

    tc->masterpool_line_pool = master_pool;
    tc->packet_lines         = packet_lines;

    for (wid_t i = 0; i < tc->workers_count; i++)
    {
        if (tc->contains_packet_node)
        {
            packet_lines[i]                 = lineCreateForWorker(0, tc, i);
            packet_lines[i]->is_packet_line = true;
        }
        else
        {
            packet_lines[i] = NULL;
        }
    }

    globalstateUpdateAllocationPadding(tc->sum_padding_left);

    // Every helper and alternative participates in splice eligibility.
    tc->supports_splice =
        WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! tc->contains_packet_node && tc->tunnels.len != 0;
    for (uint16_t i = 0; tc->supports_splice && i < tc->tunnels.len; ++i)
    {
        const unsigned flags = tunnelGetNode(tc->tunnels.tuns[i])->flags;
        if ((flags & kNodeFlagSupportsSplice) == 0 || (flags & kNodeFlagBlocksSplice) != 0)
        {
            tc->supports_splice = false;
            break;
        }
    }
    tc->finalized = true;
    return true;
}

line_t *tunnelchainCheckedPacketLine(const tunnel_chain_t *tc, wid_t wid, packet_line_requirement_t requirement)
{
    if (UNLIKELY(! tc || ! tc->finalized || ! tc->packet_lines || wid >= tc->workers_count ||
                 (requirement == kPacketLineRequired && ! tc->contains_packet_node)))
    {
        LOGF("TunnelChain: invalid packet-line slot for worker %u", (unsigned) wid);
        abortProgramNow(1);
    }

    line_t *line = tc->packet_lines[wid];
    if (UNLIKELY(tc->contains_packet_node != (line != NULL) ||
                 (line && (lineGetWID(line) != wid || line->pools != tc->line_pools || ! line->is_packet_line))))
    {
        LOGF("TunnelChain: packet-line ownership mismatch for worker %u", (unsigned) wid);
        abortProgramNow(1);
    }
    return line;
}

bool tunnelchainIsWorkerPacketLine(tunnel_chain_t *tc, const line_t *l)
{
    if (tc == NULL || l == NULL || tc->packet_lines == NULL)
    {
        return false;
    }

    // The owning worker is the only slot a packet line can occupy, so this is an
    // exact identity check and not a scan.
    wid_t wid = lineGetWID(l);

    return workerWIDIsRegistered(wid) && wid < tc->workers_count && tc->packet_lines[wid] == l;
}

static void destroyPacketLines(tunnel_chain_t *tc)
{
    // Validate all slots before returning any storage. Even an alias in
    // a later slot must be rejected while the original allocation is live.
    for (wid_t wid = 0; wid < tc->workers_count; ++wid)
    {
        line_t *line = tunnelchainCheckedPacketLine(tc, wid, kPacketLineOptional);
        // A pending progress request can outlive a turn without taking a reference.
        if (UNLIKELY(line && (line->creator || lineHasParticipants(line) || line->lifetime_holds != 1 ||
                              atomicLoadU32Relaxed(&line->allocation_refs) != 1 || line->dispatch_queue ||
                              line->progress_link.next)))
        {
            LOGF("TunnelChain: worker %u packet line still has outstanding work or references", (unsigned) wid);
            abortProgramNow(1);
        }
    }
    if (! tc->contains_packet_node)
        return;

    for (wid_t wid = 0; wid < tc->workers_count; ++wid)
    {
        line_t *line          = tc->packet_lines[wid];
        tc->packet_lines[wid] = NULL;
        line->lifetime_holds  = 0;
        lineUnref(line);
    }
}

void tunnelchainDestroy(tunnel_chain_t *tc)
{
    if (tc->finalized)
        destroyPacketLines(tc);

    /* Final release uses either the exact owner-local pool or the pool family's
     * shared master through stable provenance metadata. Keep the complete pool
     * family alive until every packet-line and external scheduling reference
     * has returned; the checked-out count enforces that ordering. */
    if (tc->masterpool_line_pool && masterpoolGetCheckedOut(tc->masterpool_line_pool) != 0)
    {
        LOGF("TunnelChain: line-pool family still has %zu outstanding allocation(s) at teardown",
             masterpoolGetCheckedOut(tc->masterpool_line_pool));
        abortProgramNow(1);
    }
    for (uint32_t i = 0; i < tc->workers_count; i++)
    {
        if (tc->line_pools[i])
        {
            genericpoolDestroy(tc->line_pools[i]);
        }
    }

    if (tc->masterpool_line_pool)
    {
        masterpoolMakeEmpty(tc->masterpool_line_pool);
        masterpoolDestroy(tc->masterpool_line_pool);
    }

    if (tc->packet_lines)
    {
        memoryFree((void *) tc->packet_lines);
    }
    memoryFree(tc);
}

static bool tunnelchainLayerRelationsMatch(const tunnel_layer_relation_registration_t *left,
                                           const tunnel_layer_relation_registration_t *right)
{
    if (left->kind != right->kind)
    {
        return false;
    }

    return (left->left_tunnel == right->left_tunnel && left->left_side == right->left_side &&
            left->right_tunnel == right->right_tunnel && left->right_side == right->right_side) ||
           (left->left_tunnel == right->right_tunnel && left->left_side == right->right_side &&
            left->right_tunnel == right->left_tunnel && left->right_side == right->left_side);
}

bool tunnelchainRegisterLayerRelation(tunnel_chain_t *chain, tunnel_t *left, tunnel_layer_side_t left_side,
                                      tunnel_t *right, tunnel_layer_side_t right_side,
                                      tunnel_layer_relation_kind_t kind)
{
    if (chain == NULL || left == NULL || right == NULL)
    {
        LOGF("tunnelchainRegisterLayerRelation: NULL argument provided");
        startupFailureRecord(1);
        return false;
    }

    if ((left_side != kTunnelLayerSidePrev && left_side != kTunnelLayerSideNext) ||
        (right_side != kTunnelLayerSidePrev && right_side != kTunnelLayerSideNext) ||
        (kind != kTunnelLayerRelationSame && kind != kTunnelLayerRelationOpposite))
    {
        LOGF("tunnelchainRegisterLayerRelation: invalid side or relation kind");
        startupFailureRecord(1);
        return false;
    }

    if (chain->layer_solution_ready || chain->finalized)
    {
        LOGF("tunnelchainRegisterLayerRelation: cannot change a solved or finalized chain");
        startupFailureRecord(1);
        return false;
    }

    const tunnel_layer_relation_registration_t candidate = {
        .left_tunnel  = left,
        .left_side    = left_side,
        .right_tunnel = right,
        .right_side   = right_side,
        .kind         = kind,
    };

    // Check for deduplication (both direct order and symmetric swapped order)
    for (uint16_t i = 0; i < chain->layer_relations_count; i++)
    {
        const tunnel_layer_relation_registration_t *r = &chain->layer_relations[i];
        if (tunnelchainLayerRelationsMatch(r, &candidate))
        {
            return true;
        }
    }

    if (chain->layer_relations_count >= kMaxLayerRelations)
    {
        LOGF("tunnelchainRegisterLayerRelation: capacity overflow (%u >= %u)",
             chain->layer_relations_count,
             (unsigned int) kMaxLayerRelations);
        startupFailureRecord(1);
        return false;
    }

    chain->layer_relations[chain->layer_relations_count++] = candidate;
    return true;
}
