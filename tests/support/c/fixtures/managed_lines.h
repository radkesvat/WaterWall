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
    tunnel_chain_t *chain = tunnelchainCreate(workers);
    for (uint16_t i = 0; i < count; ++i)
    {
        tunnel_t *t = path[i];
        twfRequire(t != NULL && t->chain == NULL, "missing or already indexed fixture tunnel");
        // Bare test endpoints have no descriptor. Real nodes retain their own padding and flags.
        if (t->node == NULL)
            t->node = &endpoint;
        twfRequire(t->node->type != NULL, "fixture node needs a type");
        tunnelchainInsert(chain, t);
        twfRequire(t->chain == chain, "fixture chain insertion failed");
    }
    uint32_t offset = 0;
    for (uint16_t i = 0; i < count; ++i)
        path[i]->onIndex(path[i], i, &offset);
    twfRequire(offset == chain->sum_line_state_size, "fixture line layout does not match reservations");
    chain->contains_packet_node = packet;
    tunnelchainFinalize(chain);
    twfRequire(chain->finalized, "fixture chain finalization failed");
    return chain;
}

static inline tunnel_chain_t *twfChainCreate(tunnel_t *const *path, uint16_t count, bool packet)
{
    return twfChainCreateForWorkers(path, count, packet, 1);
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
    twfRequire(lineCanStartWork(line, owner), "creator missing before Init");
    lineRef(line);
    return line;
}

/* Finish all work, including any canceled tasks, before dropping the observer.
 * The line pools share geometry and a family-wide checked-out count. No
 * concurrent checkouts or returns on this chain may race the balance check. */
static inline void twfReleaseObservedLine(line_t *line)
{
    twfRequire(! lineIsAlive(line) && linePendingDispatchCount(line) == 0, "line or queued work survived close");
    twfRequire(! line->has_selected_edges && ! line->init_queued, "line retained route or Init metadata");
    twfRequireEqualU32(atomicLoadU32Relaxed(&line->refc), 1, "expected only the observer reference");
    for (unsigned i = 0; i < kTunnelMaskWordCount; ++i)
        twfRequire(line->live_tunnels_mask[i] == 0, "participant survived close");
    generic_pool_t *pool = line->pools[lineGetWID(line)];
    const size_t    size = genericpoolGetItemSize(pool) - sizeof(line_t);
    for (size_t i = 0; i < size; ++i)
        twfRequire(line->tunnels_line_state[i] == 0, "retired slot retained state");
    const size_t in_use = genericpoolGetInUse(pool);
    lineUnref(line);
    twfRequire(genericpoolGetInUse(pool) + 1 == in_use, "pool did not reclaim the observed line");
}
