#pragma once

#include "wwapi.h"

#include "fixtures/assertions.h"

/* For component tests with a registered worker fixture. Bind the real
 * edges first, including any branch or private entry. The array specifies
 * distinct slots in storage order, not necessarily traversal order. The
 * caller owns the tunnels and their descriptors through twfChainDestroy. */
static inline tunnel_chain_t *twfChainCreateForWorkers(tunnel_t *const *path, uint16_t count, bool packet,
                                                       wid_t workers)
{
    static node_t endpoint = {.type = (char *) "FixtureEndpoint"};
    twfRequire(count != 0 && count <= kMaxChainLen, "invalid fixture chain length");
    twfRequire(workers != 0 && workers <= getWorkersCount(), "missing fixture workers");
    tunnel_chain_t *chain  = tunnelchainCreate(workers);
    uint32_t        offset = 0;
    for (uint16_t i = 0; i < count; ++i)
    {
        tunnel_t *t = path[i];
        twfRequire(t != NULL && t->chain == NULL, "missing or already indexed fixture tunnel");
        // Bare test endpoints have no descriptor. Real nodes retain their own padding and flags.
        if (t->node == NULL)
            t->node = &endpoint;
        twfRequire(t->node->type != NULL, "fixture node needs a type");
        twfRequire(tunnelchainInsert(chain, t) && t->chain == chain && t->chain_index == i &&
                       t->lstate_offset == offset,
                   "fixture chain insertion or slot assignment failed");
        offset += t->lstate_size;
    }
    twfRequire(offset == chain->sum_line_state_size, "fixture line layout does not match reservations");
    chain->contains_packet_node = packet;
    twfRequire(tunnelchainFinalize(chain) && chain->finalized, "fixture chain finalization failed");
    return chain;
}

static inline tunnel_chain_t *twfChainCreate(tunnel_t *const *path, uint16_t count, bool packet)
{
    return twfChainCreateForWorkers(path, count, packet, 1);
}

/* Sample the owner worker's registered deadline for controlled-clock
 * cases. Zero means the line has no closing timer. */
static inline uint64_t twfCloseDeadlineMS(const line_t *line)
{
    return lineHasCloseDeadline(line) ? line->close_item->expire_at_ms : 0;
}

/* Sample between traversals on the owner or during exclusive setup/teardown.
 * Queues, timers and observers can still hold separate physical references. */
static inline void twfRequirePacketHold(const line_t *line)
{
    twfRequire(line->is_packet_line && line->creator == NULL && line->lifetime_holds == 1 &&
                   ! lineHasParticipants(line) && lineIsAlive(line) && lineCanStartWork(line, NULL),
               "expected one chain hold and no normal participants on the worker packet line");
}

static inline void twfChainDestroy(tunnel_chain_t *chain)
{
    twfRequire(masterpoolGetCheckedOut(chain->masterpool_line_pool) ==
                   (chain->contains_packet_node ? chain->workers_count : 0U),
               "fixture retained a normal line");
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        chain->tunnels.tuns[i]->chain = NULL;
    tunnelchainDestroy(chain);
}

/* The creator still prepares its own role, publishes the transport offer
 * and sends Init. The observer lets a test check retirement after dispatch. */
static inline line_t *twfObservedLine(tunnel_t *owner)
{
    line_t *line = lineCreateForTunnel(owner, getCurrentWorkerWID());
    twfRequire(line->creator == owner && line->lifetime_holds == 0 && line->participant_count == 1 &&
                   line->slot_count == owner->chain->tunnels.len && lineCanStartWork(line, owner),
               "creator failed to take over the allocation hold before Init");
    twfRequireEqualU32(
        atomicLoadU32Relaxed(&line->allocation_refs), 1, "creator registration changed the reference count");
    lineRef(line);
    return line;
}

/* Finish all work, including any canceled tasks, before dropping the observer.
 * The line pools share geometry and a family-wide checked-out count. No
 * concurrent checkouts or returns on this chain may race the balance check. */
static inline void twfReleaseObservedLine(line_t *line)
{
    twfRequire(! lineIsAlive(line), "line survived close");
    twfRequire(lineRunnableEventCount(line) == 0 && line->backlog_count == 0, "queued work survived close");
    twfRequire(line->pending_init == NULL, "line retained a pending Init");
    twfRequire(! lineHasCloseDeadline(line), "closing deadline survived retirement");
    twfRequireEqualU32(atomicLoadU32Relaxed(&line->allocation_refs), 1, "expected only the observer reference");
    generic_pool_t *pool = line->pools[lineGetWID(line)];
    // Only phase bytes may survive. Check every transport, route link, dispatch slot and protocol reservation.
    const size_t size  = genericpoolGetItemSize(pool);
    const size_t start = offsetof(line_t, slot_storage) + line->slot_count;
    twfRequire(start <= size, "runtime slots exceed the line allocation");
    for (uint16_t i = 0; i < line->slot_count; ++i)
    {
        const uint8_t phase = line->slot_storage[i];
        twfRequire(phase == kLineSlotFresh || phase == kLineSlotRetired, "participant survived close");
    }
    for (size_t i = start; i < size; ++i)
        twfRequire(((const uint8_t *) line)[i] == 0, "retired slot retained dispatch data or protocol state");
    const size_t in_use = genericpoolGetInUse(pool);
    lineUnref(line);
    twfRequire(genericpoolGetInUse(pool) + 1 == in_use, "pool did not reclaim the observed line");
}
