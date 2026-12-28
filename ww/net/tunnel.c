#include "tunnel.h"

/*
 * Implements tunnel binding, default flow forwarding, and tunnel lifecycle.
 */

#include "loggers/internal_logger.h"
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
input_result_t tunnelDefaultUpstreamPayload(tunnel_t *self, line_t *line, input_t *input)
{
    assert(self->next != NULL || (! line->is_packet_line && lineNeighbor(line, self, true) != NULL));
    discard self;
    discard line;
    inputForward(input);
    return kInputReady;
}

// Default upstream pause function
void tunnelPacketDefaultUpstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->next != NULL || (! line->is_packet_line && lineNeighbor(line, self, true) != NULL));
    tunnelPacketNextUpstreamPause(self, line);
}

// Default upstream resume function
void tunnelPacketDefaultUpstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->next != NULL || (! line->is_packet_line && lineNeighbor(line, self, true) != NULL));
    tunnelPacketNextUpstreamResume(self, line);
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
input_result_t tunnelDefaultDownstreamPayload(tunnel_t *self, line_t *line, input_t *input)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    discard self;
    discard line;
    inputForward(input);
    return kInputReady;
}

// Default downstream pause function
void tunnelPacketDefaultDownstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    tunnelPacketPrevDownstreamPause(self, line);
}

// Default downstream resume function
void tunnelPacketDefaultDownstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->prev != NULL || line->selected_route != NULL);
    tunnelPacketPrevDownstreamResume(self, line);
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
                              .fnPacketPauseU   = &tunnelPacketDefaultUpstreamPause,
                              .fnPacketPauseD   = &tunnelPacketDefaultDownstreamPause,
                              .fnPacketResumeU  = &tunnelPacketDefaultUpstreamResume,
                              .fnPacketResumeD  = &tunnelPacketDefaultDownstreamResume,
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
