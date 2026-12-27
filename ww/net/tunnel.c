#include "tunnel.h"

/*
 * Implements tunnel binding, default flow forwarding, and tunnel lifecycle.
 */

#include "loggers/internal_logger.h"
#include "managers/node_manager.h"
#include "tunnel_route_internal.h"

static void invalidateBoundLayerSolution(const tunnel_t *t)
{
    if (t != NULL && t->chain != NULL && ! t->chain->finalized)
    {
        t->chain->layer_solution_ready = false;
    }
}

// Binds a tunnel as the upstream of another tunnel
void tunnelBindUp(tunnel_t *from, tunnel_t *to)
{
    invalidateBoundLayerSolution(from);
    invalidateBoundLayerSolution(from->next);
    invalidateBoundLayerSolution(to);
    from->next = to;
}

// Binds a tunnel as the downstream of another tunnel
void tunnelBindDown(tunnel_t *from, tunnel_t *to)
{
    // assert(to->dw == NULL); // 2 nodes cannot chain to 1 exact node
    // such chains are possible by a generic listener adapter
    // but the cyclic reference detection is already done in node map
    invalidateBoundLayerSolution(to);
    invalidateBoundLayerSolution(to->prev);
    invalidateBoundLayerSolution(from);
    to->prev = from;
}

// Binds two tunnels together (from <-> to)
void tunnelBind(tunnel_t *from, tunnel_t *to)
{
    tunnelBindUp(from, to);
    tunnelBindDown(from, to);
}

bool tunnelInsertBefore(tunnel_t *target, tunnel_t *inserted, tunnel_chain_t *chain)
{
    assert(target != NULL && inserted != NULL && chain != NULL);
    if (UNLIKELY(startupFailurePending()))
    {
        return false;
    }
    assert(target != inserted && target->prev != NULL && target->prev != inserted);
    assert(target->chain == NULL && inserted->chain == NULL);
    assert(inserted->prev == NULL && inserted->next == NULL);
    assert(! chain->finalized);

    tunnelchainInsert(chain, inserted);
    if (UNLIKELY(startupFailurePending()))
    {
        return false;
    }

    tunnel_t *prev = target->prev;
    if (prev->next == target)
    {
        prev->next = inserted;
    }
    inserted->prev = prev;
    inserted->next = target;
    target->prev   = inserted;
    return true;
}

// Resolves the callable upstream entry of a branch bound below `owner`.
// A target may insert internal tunnels in front of itself while chaining, so the
// real entry is the head bound directly below `owner`. Walk target's prev-links
// until the tunnel whose prev is `owner` is found; a target that inserts nothing
// returns itself. Returns NULL if target is not reachable from owner.
tunnel_t *tunnelGetBranchEntry(tunnel_t *owner, tunnel_t *target)
{
    tunnel_t *entry = target;
    for (uint16_t i = 0; i < kMaxChainLen && entry != NULL; ++i)
    {
        if (entry->prev == owner)
        {
            return entry;
        }

        entry = entry->prev;
    }

    return NULL;
}

// Default upstream initialization function
void tunnelDefaultUpstreamInit(tunnel_t *self, line_t *line)
{
    assert(self->next != NULL);
    tunnelNextUpstreamInit(self, line);
}

// The dispatcher reserves upstream Est for packet lines.
void tunnelDefaultUpstreamEst(tunnel_t *self, line_t *line)
{
    discard self;
    discard line;
    LOGF("Tunnel: UpstreamEst is disabled by default");
    abortProgramNow(1);
}

// Default upstream finalization function
void tunnelDefaultUpstreamFinish(tunnel_t *self, line_t *line)
{
    if (line->is_packet_line)
        tunnelNextUpstreamFinish(self, line);
}

/* A selector can have no static next. Its Init fixes the route even
 * while the chosen entry is waiting to attach. */
void tunnelDefaultUpstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload)
{
    assert(self->next != NULL || (! line->is_packet_line && lineNeighbor(line, self, true) != NULL));
    tunnelNextUpstreamPayload(self, line, payload);
}

// Default upstream pause function
void tunnelDefaultUpstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->next != NULL || (! line->is_packet_line && lineNeighbor(line, self, true) != NULL));
    tunnelNextUpstreamPause(self, line);
}

// Default upstream resume function
void tunnelDefaultUpstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->next != NULL || (! line->is_packet_line && lineNeighbor(line, self, true) != NULL));
    tunnelNextUpstreamResume(self, line);
}

// The dispatcher reserves downstream Init for packet lines.
void tunnelDefaultDownstreamInit(tunnel_t *self, line_t *line)
{
    discard self;
    discard line;
    LOGF("Tunnel: DownstreamInit is disabled by default");
    abortProgramNow(1);
}

// Default downstream establishment function
void tunnelDefaultDownstreamEst(tunnel_t *self, line_t *line)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    tunnelPrevDownstreamEst(self, line);
}

// Default downstream finalization function
void tunnelDefaultDownstreamFinish(tunnel_t *self, line_t *line)
{
    if (line->is_packet_line)
        tunnelPrevDownstreamFinish(self, line);
}

// Default downstream payload function
void tunnelDefaultDownstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    tunnelPrevDownstreamPayload(self, line, payload);
}

// Default downstream pause function
void tunnelDefaultDownstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    tunnelPrevDownstreamPause(self, line);
}

// Default downstream resume function
void tunnelDefaultDownstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    tunnelPrevDownstreamResume(self, line);
}

// Default function to handle tunnel chaining
void tunnelDefaultOnChain(tunnel_t *t, tunnel_chain_t *tc)
{
    node_t *node = tunnelGetNode(t);

    if (node->hash_next == 0x0)
    {
        tunnelchainInsert(tc, t);
        return;
    }

    node_t *next = nodemanagerGetConfigNodeByHash(node->node_manager_config, node->hash_next);

    if (next == NULL)
    {
        LOGF("Node Map Failure: node (\"%s\")->next (\"%s\") not found", node->name, node->next);
        startupFailureRecord(1);
        return;
    }

    assert(next->instance); // every node in node map is created before chaining

    tunnel_t *tnext = next->instance;
    if (tnext->prev != NULL)
    {
        LOGF("Node Map Failure: Node (%s) wanted to bind to (%s) which is already bounded by %s",
             t->node->name,
             tnext->node->name,
             tnext->prev->node->name);
        startupFailureRecord(1);
        return;
    }

    tunnelBind(t, tnext);

    tunnelchainInsert(tc, t);
    if (UNLIKELY(startupFailurePending()))
    {
        return;
    }

    if (tnext->chain != NULL)
    {
        // this can happen when something like bridge node is present in the chain
        tunnelchainCombine(tnext->chain, tc);
    }
    else
    {
        tnext->onChain(tnext, tc);
        if (UNLIKELY(startupFailurePending()))
        {
            return;
        }
    }
}

// Default function to handle tunnel indexing
void tunnelDefaultOnIndex(tunnel_t *t, uint16_t index, uint32_t *mem_offset)
{
    t->chain_index   = index;
    t->lstate_offset = *mem_offset;

    *mem_offset += t->lstate_size;
}

// Default function to prepare the tunnel
void tunnelDefaultOnPrepare(tunnel_t *t)
{
    discard t;
}

// Default function to start the tunnel
void tunnelDefaultOnStart(tunnel_t *t)
{
    discard t;
}

void tunnelDefaultOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard t;
    discard context;
}

void tunnelDefaultOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard t;
    discard wid;
    discard context;
}

void tunnelDefaultOnQuiesceWait(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard t;
    discard context;
}

void tunnelDefaultOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard t;
    discard wid;
    discard context;
}

void tunnelDefaultOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard t;
    discard context;
}

void tunnelDefaultOnDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    tunnelDestroy(t);
}

void tunnelOwnedChildQuiesceRequest(tunnel_t *child)
{
    child->onQuiesceRequest(child, wwLifecycleOwnedChildStop());
}

void tunnelOwnedChildWorkerQuiesce(tunnel_t *child, wid_t wid)
{
    child->onWorkerQuiesce(child, wid, wwLifecycleOwnedChildStop());
}

void tunnelOwnedChildQuiesceWait(tunnel_t *child)
{
    child->onQuiesceWait(child, wwLifecycleOwnedChildStop());
}

void tunnelOwnedChildWorkerStop(tunnel_t *child, wid_t wid)
{
    child->onWorkerStop(child, wid, wwLifecycleOwnedChildStop());
}

void tunnelOwnedChildStop(tunnel_t *child)
{
    child->onStop(child, wwLifecycleOwnedChildStop());
}

void tunnelOwnedChildDestroy(tunnel_t *child)
{
    child->onDestroy(child, wwLifecycleOwnedChildStop());
}

// Creates a new tunnel instance
tunnel_t *tunnelCreate(node_t *node, size_t tstate_size, size_t lstate_size)
{
    /*
     * Both state sizes must remain representable after their respective
     * alignment. Tunnel-wide state retains cache alignment; worker-owned
     * per-line slots need only the alignment required by their zeroing helper.
     */
    uint32_t aligned_tstate_size;
    uint32_t aligned_lstate_size;
    if (UNLIKELY(! tunnelTryAlignStateSize(tstate_size, &aligned_tstate_size) ||
                 ! tunnelTryAlignLineStateSize(lstate_size, &aligned_lstate_size)))
    {
        return NULL;
    }

    /* Still needed on a 32-bit build, where size_t is no wider than uint32_t. */
    const size_t required_size = sizeof(tunnel_t) + (size_t) aligned_tstate_size;
    if (required_size < sizeof(tunnel_t))
    {
        return NULL;
    }

    // allocate memory, placing tunnel_t at a line cache address boundary
    tunnel_t *tunnel_ptr = memoryAllocateCacheAlignedZero(required_size);
    if (tunnel_ptr == NULL)
    {
        // Handle memory allocation failure
        return NULL;
    }

    *tunnel_ptr = (tunnel_t) {.fnInitU          = &tunnelDefaultUpstreamInit,
                              .fnInitD          = &tunnelDefaultDownstreamInit,
                              .fnPayloadU       = &tunnelDefaultUpstreamPayload,
                              .fnPayloadD       = &tunnelDefaultDownstreamPayload,
                              .fnEstU           = &tunnelDefaultUpstreamEst,
                              .fnEstD           = &tunnelDefaultDownstreamEst,
                              .fnFinishU        = &tunnelDefaultUpstreamFinish,
                              .fnFinishD        = &tunnelDefaultDownstreamFinish,
                              .fnPauseU         = &tunnelDefaultUpstreamPause,
                              .fnPauseD         = &tunnelDefaultDownstreamPause,
                              .fnResumeU        = &tunnelDefaultUpstreamResume,
                              .fnResumeD        = &tunnelDefaultDownstreamResume,
                              .onChain          = &tunnelDefaultOnChain,
                              .onIndex          = &tunnelDefaultOnIndex,
                              .onPrepare        = &tunnelDefaultOnPrepare,
                              .onStart          = &tunnelDefaultOnStart,
                              .onQuiesceRequest = &tunnelDefaultOnQuiesceRequest,
                              .onWorkerQuiesce  = &tunnelDefaultOnWorkerQuiesce,
                              .onQuiesceWait    = &tunnelDefaultOnQuiesceWait,
                              .onWorkerStop     = &tunnelDefaultOnWorkerStop,
                              .onStop           = &tunnelDefaultOnStop,
                              .onDestroy        = &tunnelDefaultOnDestroy,
                              .tstate_size      = aligned_tstate_size,
                              .lstate_size      = aligned_lstate_size,
                              .node             = node};
    atomicLogRateLimiterInitialize(&tunnel_ptr->transport_refusal_log);

    return tunnel_ptr;
}

// Destroys a tunnel instance
void tunnelDestroy(tunnel_t *self)
{
    memoryFreeAligned(self);
}
