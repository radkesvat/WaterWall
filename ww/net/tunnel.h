#pragma once

/*
 * Core tunnel interface, callback types, and default tunnel behavior.
 */

#include "address_context.h"
#include "buffer_pool.h"
#include "chain.h"
#include "generic_pool.h"
#include "line_types.h"
#include "loggers/log_rate_limiter.h"
#include "shiftbuffer.h"
#include "wlibc.h"
#include "wloop.h"
#include "worker.h"

/*
    Tunnels basically encapsulate/decapsulate the packets and pass them to the next tunnel.
    Something like this:

    ------------------------------ chain ---------------------------------

      --------------            --------------            --------------
      |            | ---------> |            | ---------> |            |
      |  Tunnel 1  |            |  Tunnel 2  |            |  Tunnel 3  |
      |            | <--------- |            | <--------- |            |
      --------------            --------------            --------------

    ----------------------------------------------------------------------

    Tunnel 1 and 3 are also called adapters since they have an OS socket to read and write to.

    Nodes are mostly pairs, meaning that one pair is the client (imagine a node that encrypts data)
    and the other node is the server (imagine a node that decrypts data).

    We don't care what a node is doing with packets
    as long as it provides an upstream and downstream function, it's a node that can join the chain.

    And each tunnel knows that every connection can belong to any thread,
    so we created everything thread-local, such as buffer pools, event loops, etc...
*/

typedef struct node_s         node_t;
typedef struct tunnel_s       tunnel_t;
typedef struct tunnel_chain_s tunnel_chain_t;
typedef struct tunnel_array_s tunnel_array_t;

enum
{
    // Worker-owned line states share cache lines; aligned zeroing requires 32 bytes.
    kTunnelLineStateAlignment = 32,
    // Stream producers leave space for framing. Datagram boundaries are indivisible.
    kTunnelPayloadHandoffBytes = 1U << 20
};

typedef void (*TunnelStatusCb)(tunnel_t *);
typedef void (*TunnelLifecycleCb)(tunnel_t *, const ww_lifecycle_context_t *context);
typedef void (*TunnelWorkerLifecycleCb)(tunnel_t *, wid_t wid, const ww_lifecycle_context_t *context);
typedef void (*TunnelChainFn)(tunnel_t *, tunnel_chain_t *chain);
/*
 * onIndex runs once after layer resolution and topology expansion have reached
 * a fixed point. The chain topology and its solved edge domains are final by
 * then; implementations may consume them, but must not mutate the chain.
 */
typedef void (*TunnelIndexFn)(tunnel_t *, uint16_t index, uint32_t *mem_offset);
/*
 * Runs after each successful layer solve and before indexing. The callback sees
 * the current solved topology snapshot, which is not necessarily final. It may
 * derive state from that snapshot and may materialize private topology. Return
 * true if and only if topology changed; that immediately invalidates the
 * snapshot and makes NodeManager solve again. Callbacks must tolerate repeated
 * calls. The topology is final only after every callback in a complete pass
 * reports no change.
 */
typedef bool (*TunnelSolvedTopologyFn)(tunnel_t *, tunnel_chain_t *chain);
/* On a normal line Init travels upstream and Est travels downstream.
 * Only worker packet lines can use the other two lifecycle directions. */
typedef enum tunnel_flow_kind_e
{
    kTunnelFlowInit,
    kTunnelFlowEst,
    kTunnelFlowFinish,
    kTunnelFlowPayload,
    kTunnelFlowPause,
    kTunnelFlowResume
} tunnel_flow_kind_t;

typedef void (*TunnelFlowRoutineInit)(tunnel_t *, line_t *line);
typedef void (*TunnelFlowRoutinePayload)(tunnel_t *, line_t *line, sbuf_t *payload);
/* Report transport readiness through Est, including for a reused connection.
 * Est can repeat. Each tunnel keeps any one-time guard in its own line state. */
typedef void (*TunnelFlowRoutineEst)(tunnel_t *, line_t *line);
/*
 * Finish closes the sender's direction: never reflect any callback on that line.
 * On a normal line give tunnelCloseFrom() the callback for local cleanup.
 * The dispatcher retires that slot and orders Finish behind accepted output.
 * Other participants can keep working until their own retirement or Finish.
 * On receipt forward only away from the sender and clear local state. The
 * dispatcher retires the recipient and releases the final creator reference.
 * A handler may retire only its own slot. Use directional dispatch helpers
 * for every flow event. Never access a neighbor's private state or resources.
 * Future protocol work needs an independent line/session chosen before Init.
 *
 * Publish group retirement and detach associations before calling out. Defer a
 * distinct sibling notification if it can reenter the original active close.
 * Refusal, cancellation and shutdown must settle that notification without
 * reviving the association. Packet lines remain chain-owned. See Part 2,
 * "Closing a normal line" and "Sibling notifications during Finish".
 */
typedef void (*TunnelFlowRoutineFinish)(tunnel_t *, line_t *line);
/* Settle resources and zero the aligned slot once. Cleanup cannot start
 * another send on this line. Its own admission is already closed. */
typedef void (*TunnelSlotCleanup)(tunnel_t *, line_t *line);
/*
 * Pause/Resume are repeatable advisory notifications, not counted holds or a
 * core Payload gate. Tunnels that never originate Pause use forwarding defaults.
 * Every Pause originator combines its local hold with the latest received pressure
 * for the same line and producer direction; neither reason's Resume may release
 * the other. No whole-connection state or issuer counting is required. A bounded
 * admitted batch can still arrive. Independent drains wait for permission and
 * the previous handoff's delivery and feedback before starting new work.
 *
 * A middle tunnel originating Pause must arrange its own Resume or close even
 * if no further input arrives. Publish received and local pressure before callbacks;
 * send Resume only when both have cleared. In-flight payload may still arrive.
 * FIFO, protocol ordering, line lifetime and Finish rules apply to every send.
 * The forwarding defaults relay each notification. A protocol can give
 * up its slot's state only after its local holds have settled.
 */
typedef void (*TunnelFlowRoutinePause)(tunnel_t *, line_t *line);
typedef void (*TunnelFlowRoutineResume)(tunnel_t *, line_t *line);
typedef splice_retcode_t (*TunnelFlowRoutineSplice)(tunnel_t *, line_t *line, int pipe_fd, size_t len);

/* Host services used by the public helpers, including in header-only nodes. */
typedef void (*TunnelDispatchFlowFn)(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream,
                                     sbuf_t *payload, tunnel_t *sender);
typedef void (*TunnelCloseFn)(tunnel_t *, line_t *, TunnelSlotCleanup);
typedef void (*TunnelTransparentFn)(tunnel_t *, line_t *, TunnelSlotCleanup);
typedef void (*TunnelBypassFn)(tunnel_t *, line_t *);
typedef bool (*TunnelSlotRetiringFn)(const line_t *, const tunnel_t *);
typedef bool (*TunnelNeighborAttachedFn)(tunnel_t *, line_t *, bool upstream);
typedef void (*TunnelPayloadBlockFn)(tunnel_t *, line_t *, bool upstream, bool block);

/*
 * External nodes use this layout for callbacks and inline state access.
 * Update the external-node ABI revision for incompatible layout changes.
 * chain_index selects the per-line mask bits. lstate_offset locates this tunnel's
 * byte range in each line.
 */
struct tunnel_s
{
    tunnel_t       *next, *prev;
    tunnel_chain_t *chain;
    uint32_t        tstate_size;
    uint32_t        lstate_size;
    uint32_t        lstate_offset;
    uint16_t        chain_index;

    // Take ownership of an upstream payload buffer; onward delivery goes toward next.
    TunnelFlowRoutinePayload fnPayloadU;
    // Take ownership of a downstream payload buffer; onward delivery goes toward prev.
    TunnelFlowRoutinePayload fnPayloadD;
    // Keep the host dispatcher next to the payload handlers used on each hop.
    TunnelDispatchFlowFn fnDispatchFlow;
    // Handle upstream line initialization toward next; initialize this tunnel's per-line state.
    TunnelFlowRoutineInit fnInitU;
    // Packet lines only. Handle downstream initialization toward prev.
    TunnelFlowRoutineInit fnInitD;
    // Handle Finish from prev: clean up local line state and never send a callback back toward prev.
    TunnelFlowRoutineFinish fnFinishU;
    // Handle Finish from next: clean up local line state and never send a callback back toward next.
    TunnelFlowRoutineFinish fnFinishD;
    // Receive repeatable advisory Pause from prev; ordinary middle tunnels forward toward next.
    TunnelFlowRoutinePause fnPauseU;
    // Receive repeatable advisory Pause from next; ordinary middle tunnels forward toward prev.
    TunnelFlowRoutinePause fnPauseD;
    // Receive repeatable advisory Resume from prev; ordinary middle tunnels forward toward next.
    TunnelFlowRoutineResume fnResumeU;
    // Receive repeatable advisory Resume from next; ordinary middle tunnels forward toward prev.
    TunnelFlowRoutineResume fnResumeD;
    // Packet lines only. Handle an upstream establishment notification toward next.
    TunnelFlowRoutineEst fnEstU;
    // Handle a downstream establishment notification; onward notification goes toward prev.
    TunnelFlowRoutineEst fnEstD;

    // Bind neighbours and insert the tunnel into a chain during topology construction.
    TunnelChainFn onChain;
    // Optional. Return true after changing topology to request another solve before indexing.
    TunnelSolvedTopologyFn onSolvedTopology;
    // Assign the chain index and per-line state offset once topology and layer resolution are final.
    TunnelIndexFn onIndex;
    // Prepare chain-dependent resources before onStart begins normal operation.
    TunnelStatusCb onPrepare;
    // Start normal operation, such as listening, connecting, or bootstrapping packet lines.
    TunnelStatusCb onStart;
    // Main thread: close admission and request producer stop without blocking; preserve resources needed for drain.
    TunnelLifecycleCb onQuiesceRequest;
    // Each owner worker: detach its timers, watchers, and callback sources before acknowledging quiescence.
    TunnelWorkerLifecycleCb onWorkerQuiesce;
    // Main thread, after all workers quiesce: join or detach external producers; preserve resources needed for drain.
    TunnelLifecycleCb onQuiesceWait;
    // Each owner worker: drain its source-owned and internally created normal lines while cleanup resources remain
    // live. Other nodes may not have drained yet; check borrowed registries only at onDestroy.
    TunnelWorkerLifecycleCb onWorkerStop;
    // Main thread, after all worker drains: release remaining shared resources; do not touch worker-affine handles.
    TunnelLifecycleCb onStop;
    // Main thread: free remaining resources and the tunnel instance after callbacks, lines, and references are gone.
    TunnelLifecycleCb onDestroy;

    node_t                   *node;
    atomic_log_rate_limiter_t transport_refusal_log;

    // Host-bound line operations let external nodes use helpers without linking private worker symbols.
    TunnelCloseFn            fnCloseFrom;
    TunnelTransparentFn      fnMakeTransparent;
    TunnelBypassFn           fnBypassPacket;
    TunnelSlotRetiringFn     fnSlotRetiring;
    TunnelNeighborAttachedFn fnNeighborAttached;
    TunnelPayloadBlockFn     fnSetPayloadBlocked;

    // tunnel itself will be aligned to cache line when allocating memory
    MSVC_ATTR_ALIGNED_LINE_CACHE uint8_t state[] GNU_ATTR_ALIGNED_LINE_CACHE;
};

/**
 * @brief Create a tunnel with forwarding defaults for normal lines.
 * Packet-only directions require explicit handlers or the packet constructor.
 *
 * @param node Pointer to the node.
 * @param tstate_size Size of the tunnel state.
 * @param lstate_size Size of the line state.
 * @return tunnel_t* Pointer to the created tunnel.
 */
tunnel_t *tunnelCreate(node_t *node, size_t tstate_size, size_t lstate_size);

/** Report a live input refusal. The first refusal is immediate, then at most one warning per tunnel per second. */
void tunnelLogTransportRefusal(tunnel_t *t, const address_context_t *destination, uint8_t allowed);
/** Variant for a node whose input requirement is more specific than a TCP/UDP mask. */
void tunnelLogTransportRequirement(tunnel_t *t, const address_context_t *destination, const char *requirement);

/**
 * @brief Destroys a tunnel instance.
 *
 * @param self Pointer to the tunnel.
 */
void tunnelDestroy(tunnel_t *self);

/**
 * @brief Sets the state of the tunnel.
 *
 * @param self Pointer to the tunnel.
 * @param state Pointer to the state.
 */
static inline void tunnelSetState(tunnel_t *self, void *state)
{
    memoryCopy(&(self->state[0]), state, self->tstate_size);
}

/**
 * @brief Binds two tunnels together (from <-> to).
 *
 * @param from Pointer to the source tunnel.
 * @param to Pointer to the destination tunnel.
 */
void tunnelBind(tunnel_t *from, tunnel_t *to);

/**
 * @brief Binds a tunnel as the downstream of another tunnel.
 *
 * @param from Pointer to the source tunnel.
 * @param to Pointer to the destination tunnel.
 */
void tunnelBindDown(tunnel_t *from, tunnel_t *to);

/**
 * @brief Binds a tunnel as the upstream of another tunnel.
 *
 * @param from Pointer to the source tunnel.
 * @param to Pointer to the destination tunnel.
 */
void tunnelBindUp(tunnel_t *from, tunnel_t *to);

/**
 * Register and link a private predecessor during onChain construction.
 *
 * target must be unchained and already have a previous tunnel. inserted must be
 * distinct, unbound and unchained; chain must be mutable. The caller validates
 * node-specific settings before calling. A pending startup failure returns false
 * without changing the topology.
 *
 * Registers inserted before changing links. On insertion failure, records startup
 * failure and returns false with links unchanged. On success, replaces prev->next
 * only when it points to target, preserving an owner's separate main branch.
 * target remains unregistered; its insertion and onward traversal belong to the
 * caller. No allocation, destruction or callbacks occur here.
 */
bool tunnelInsertBefore(tunnel_t *target, tunnel_t *inserted, tunnel_chain_t *chain);

/**
 * @brief Resolves the callable upstream entry of a branch bound below @p owner.
 *
 * When a tunnel binds another node below itself (a fallback, route target,
 * destination, or helper branch) and later drives it directly through
 * tunnelUpstream*() / tunnelDownstream*(), it must call the branch *entry*, not
 * the raw node instance it was given. A target may insert internal tunnels in
 * front of itself while chaining (for example a connector's domain-setup +
 * DomainResolver pair), in which case the real entry is the head that ends up
 * bound directly below @p owner.
 *
 * This walks @p target's prev-links until it reaches the tunnel whose prev is
 * @p owner. For a target that inserts nothing, @p target itself is returned.
 *
 * Must be called only after @p target has been chained (so any internal tunnels
 * are already inserted and prev-linked back toward @p owner).
 *
 * @param owner  The tunnel that bound @p target below itself.
 * @param target The raw bound node instance.
 * @return The branch entry tunnel, or NULL if @p target is not reachable from
 *         @p owner.
 */
tunnel_t *tunnelGetBranchEntry(tunnel_t *owner, tunnel_t *target);

/**
 * @brief Default upstream initialization function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultUpstreamInit(tunnel_t *self, line_t *line);

/**
 * @brief Reject a packet line's upstream Est unless the tunnel handles it.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultUpstreamEst(tunnel_t *self, line_t *line);

/**
 * @brief Default upstream finish function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultUpstreamFinish(tunnel_t *self, line_t *line);

/**
 * @brief Default upstream payload function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 * @param payload Pointer to the payload.
 */
void tunnelDefaultUpstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload);

/**
 * @brief Default upstream pause function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultUpstreamPause(tunnel_t *self, line_t *line);

/**
 * @brief Default upstream resume function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultUpstreamResume(tunnel_t *self, line_t *line);

/**
 * @brief Reject a packet line's downstream Init unless the tunnel handles it.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultDownstreamInit(tunnel_t *self, line_t *line);

/**
 * @brief Default downstream establishment function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultDownstreamEst(tunnel_t *self, line_t *line);

/**
 * @brief Default downstream finish function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultDownstreamFinish(tunnel_t *self, line_t *line);

/**
 * @brief Default downstream payload function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 * @param payload Pointer to the payload.
 */
void tunnelDefaultDownstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload);

/**
 * @brief Default downstream pause function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultDownstreamPause(tunnel_t *self, line_t *line);

/**
 * @brief Default downstream resume function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelDefaultDownstreamResume(tunnel_t *self, line_t *line);

/**
 * @brief Default function to handle tunnel chaining.
 *
 * This call, and any nested onChain callback, may merge @p tc into an already-built
 * downstream chain and destroy @p tc. A custom onChain implementation that continues
 * afterward must reacquire the active chain with tunnelGetChain(t) before reusing it.
 *
 * @param t Pointer to the tunnel.
 * @param tc Pointer to the tunnel chain.
 */
void tunnelDefaultOnChain(tunnel_t *t, tunnel_chain_t *tc);

/**
 * @brief Default function to handle tunnel indexing.
 *
 * @param arr Pointer to the tunnel array.
 * @param index index.
 * @param mem_offset Pointer to the memory offset.
 */
void tunnelDefaultOnIndex(tunnel_t *t, uint16_t index, uint32_t *mem_offset);

/**
 * @brief Default function to prepare the tunnel.
 *
 * @param t Pointer to the tunnel.
 */
void tunnelDefaultOnPrepare(tunnel_t *t);

/**
 * @brief Default function to start the tunnel.
 *
 * @param t Pointer to the tunnel.
 */
void tunnelDefaultOnStart(tunnel_t *t);
/**
 * @brief Default function to stop the tunnel.
 *
 * @param t Pointer to the tunnel.
 */
void tunnelDefaultOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void tunnelDefaultOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void tunnelDefaultOnQuiesceWait(tunnel_t *t, const ww_lifecycle_context_t *context);
void tunnelDefaultOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);

/**
 * @brief Default function to stop worker-local tunnel resources.
 *
 * @param t Tunnel instance.
 * @param wid Worker whose local resources are being stopped.
 */
void tunnelDefaultOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void tunnelDefaultOnDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

void tunnelOwnedChildQuiesceRequest(tunnel_t *child);
void tunnelOwnedChildWorkerQuiesce(tunnel_t *child, wid_t wid);
void tunnelOwnedChildQuiesceWait(tunnel_t *child);
void tunnelOwnedChildWorkerStop(tunnel_t *child, wid_t wid);
void tunnelOwnedChildStop(tunnel_t *child);
void tunnelOwnedChildDestroy(tunnel_t *child);

/**
 * @brief Retrieves the state of the tunnel.
 *
 * @param self Pointer to the tunnel.
 * @return void* Pointer to the state of the tunnel.
 */
static void *tunnelGetState(tunnel_t *self)
{
    return &(self->state[0]);
}

/**
 * @brief Retrieves the chain of the tunnel.
 *
 * @param self Pointer to the tunnel.
 * @return tunnel_chain_t* Pointer to the chain of the tunnel.
 */
static tunnel_chain_t *tunnelGetChain(tunnel_t *self)
{
    return self->chain;
}

/**
 * @brief Retrieves the node of the tunnel.
 *
 * @param self Pointer to the tunnel.
 * @return node_t* Pointer to the node of the tunnel.
 */
static node_t *tunnelGetNode(tunnel_t *self)
{
    return self->node;
}

/**
 * @brief Retrieves the state size of the tunnel.
 *
 * @param self Pointer to the tunnel.
 * @return uint32_t State size of the tunnel.
 */
static uint32_t tunnelGetStateSize(tunnel_t *self)
{
    return self->tstate_size;
}

/**
 * @brief Retrieves the line state size of the tunnel.
 *
 * @param self Pointer to the tunnel.
 * @return uint32_t Line state size of the tunnel.
 */
static uint32_t tunnelGetLineStateSize(tunnel_t *self)
{
    return self->lstate_size;
}

/**
 * @brief True when rounding @p size up to a cache line would wrap.
 *
 * The rounding below is 32-bit arithmetic, so UINT32_MAX became zero and
 * tunnelCreate() returned a tunnel whose state sizes were both zero instead of
 * reporting the overflow its contract promises. Callers must reject first.
 */
static inline bool tunnelTryAlignStateSize(size_t size, uint32_t *aligned_size)
{
    const size_t maximum = (size_t) UINT32_MAX - ((size_t) kCpuLineCacheSize - 1U);
    if (size > maximum || aligned_size == NULL)
    {
        return false;
    }

    *aligned_size = (uint32_t) ((size + (size_t) kCpuLineCacheSize - 1U) & ~((size_t) kCpuLineCacheSize - 1U));
    return true;
}

/** Round a per-line state reservation without overflowing its 32-bit size. */
static inline bool tunnelTryAlignLineStateSize(size_t size, uint32_t *aligned_size)
{
    const size_t mask = (size_t) kTunnelLineStateAlignment - 1U;
    if (size > (size_t) UINT32_MAX - mask || aligned_size == NULL)
    {
        return false;
    }

    *aligned_size = (uint32_t) ((size + mask) & ~mask);
    return true;
}

static bool tunnelStateSizeOverflows(uint32_t size)
{
    uint32_t aligned_size;
    return ! tunnelTryAlignStateSize((size_t) size, &aligned_size);
}

/**
 * @brief Retrieves the correctly aligned state size.
 *
 * Only valid for a size that tunnelStateSizeOverflows() does not reject; the caller is
 * responsible for that check because this cannot report a failure.
 *
 * @param size Size to be aligned.
 * @return uint32_t Correctly aligned state size.
 */
static uint32_t tunnelGetCorrectAlignedStateSize(uint32_t size)
{
    uint32_t   aligned_size = 0;
    const bool valid        = tunnelTryAlignStateSize((size_t) size, &aligned_size);
    assert(valid);
    if (UNLIKELY(! valid))
    {
        printError("tunnelGetCorrectAlignedStateSize: tunnel state size %u alignment overflow", (unsigned int) size);
        abortProgramNow(1);
    }
    return aligned_size;
}

/**
 * @brief Retrieves the correctly aligned line state size.
 *
 * @param size Size to be aligned.
 * @return uint32_t Correctly aligned line state size.
 */
static uint32_t tunnelGetCorrectAlignedLineStateSize(size_t size)
{
    uint32_t   aligned_size = 0;
    const bool valid        = tunnelTryAlignLineStateSize(size, &aligned_size);
    assert(valid);
    if (UNLIKELY(! valid))
    {
        printError("tunnelGetCorrectAlignedLineStateSize: line state size %zu alignment overflow", size);
        abortProgramNow(1);
    }
    return aligned_size;
}

static_assert(sizeof(((line_t *) 0)->enabled_tunnels_mask) * CHAR_BIT >= kMaxChainLen,
              "Every tunnel must fit in the line's enabled mask");

/* Normal lines visit every hop. A new slot starts enabled and unattached.
 * Init attaches it, transparency disables the protocol, and retirement
 * clears both bits. Packet lines use only the enabled bit for route bypass. */
static inline bool tunnelIsEnabledForLine(const tunnel_t *t, const line_t *line)
{
    assert(t != NULL && line != NULL && t->chain_index < kMaxChainLen);
    return (line->enabled_tunnels_mask[t->chain_index / kTunnelMaskWordBits] &
            (UINT64_C(1) << (t->chain_index % kTunnelMaskWordBits))) != 0;
}

/* A transparent relay still owes forwarding and retirement on Finish. */
static inline bool lineTunnelIsAttached(const line_t *line, const tunnel_t *t)
{
    assert(line != NULL && t != NULL && t->chain_index < kMaxChainLen);
    return (line->attached_tunnels_mask[t->chain_index / kTunnelMaskWordBits] &
            (UINT64_C(1) << (t->chain_index % kTunnelMaskWordBits))) != 0;
}

static inline bool tunnelIsTransparentForLine(const tunnel_t *t, const line_t *line)
{
    return ! line->is_packet_line && lineTunnelIsAttached(line, t) && ! tunnelIsEnabledForLine(t, line);
}

/* Inspect the actual normal-line hop, including transparent slots and
 * selected merges. Attachment alone does not establish Payload admission
 * or delivery. In-tree accounting uses tunnelSubmitPayload for admission. */
static inline bool tunnelNeighborIsAttached(tunnel_t *self, line_t *line, bool upstream)
{
    assert(! line->is_packet_line);
    return self->fnNeighborAttached(self, line, upstream);
}

/* Only the receiver can block its own normal slot. This gates Payload,
 * never control or the other direction. Unblock schedules ordered delivery
 * after the outer callback. Pause/Resume remain separate producer signals. */
static inline void tunnelBlockUpstreamPayload(tunnel_t *self, line_t *line)
{
    self->fnSetPayloadBlocked(self, line, true, true);
}

static inline void tunnelUnblockUpstreamPayload(tunnel_t *self, line_t *line)
{
    self->fnSetPayloadBlocked(self, line, true, false);
}

static inline void tunnelBlockDownstreamPayload(tunnel_t *self, line_t *line)
{
    self->fnSetPayloadBlocked(self, line, false, true);
}

static inline void tunnelUnblockDownstreamPayload(tunnel_t *self, line_t *line)
{
    self->fnSetPayloadBlocked(self, line, false, false);
}

/* Only entries in this line's worker FIFO count as runnable. Input held
 * at a blocked receiver waits separately. CanStartBatch also
 * requires a live line, open dispatch and no active traversal or FIFO drive.
 * The producer still checks its own slot, resources and pressure. */
bool tunnelDispatchHasRunnableEntries(const line_t *line);
bool tunnelDispatchCanStartBatch(const line_t *line);

/* In-tree owner-worker queries. Fits checks queue space without reserving
 * it or taking the buffer. Inline delivery needs no space. Pending includes
 * empty buffers. The receiver query covers only its parked input. */
bool tunnelPayloadFitsQueue(const line_t *line, bool upstream, const sbuf_t *buf);
/* Include an inline handoff to the selected neighbor. Useful when a middle
 * writer's parked input already occupies the directional allowance. */
bool tunnelNeighborPayloadFits(tunnel_t *self, line_t *line, bool upstream, const sbuf_t *buf);
/* A released FIFO still holds independent writers. A received Finish can
 * append fitting final bytes behind ready work until the receiver reblocks. */
bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream);
bool tunnelPayloadPending(const line_t *line, bool upstream);
bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream);

/* Everything that can delay the next independent handoff, including a
 * queued control event and a payload parked outside the worker FIFO. */
static inline bool tunnelDeliveryPending(const line_t *line, bool upstream)
{
    return tunnelDispatchHasRunnableEntries(line) || tunnelPayloadPending(line, upstream);
}

/* Owner-only decision after the current root and the line's queued feedback.
 * Requests run in registration order on the primary line. The linked form
 * also waits for the specified companion's deliveries. It does not wait for
 * that companion's decisions, so two linked decisions cannot deadlock.
 * Zero-initialize and cancel before clearing or moving the owner's storage.
 * The worker holds the allocation, not permission to use a protocol slot.
 * The record is idle during run. A direct call outside a callback can run
 * before return. Identical pending requests coalesce. Quiescence unlinks
 * without calling run, so the owner keeps all resource cleanup obligations. */
typedef struct tunnel_feedback_wait_s
{
    struct list_node node, order;
    line_t          *line, *companion;
    tunnel_t        *receiver;
    void (*run)(void *);
    void *userdata;
    bool  wait_payload, wait_open, upstream;
} tunnel_feedback_wait_t;

/* Wait for runnable feedback and either all outstanding handoffs in
 * this direction or only this receiver's input. These waits are independent
 * of the ordered feedback list so a blocked sender cannot delay its release. */
WW_MUST_USE bool tunnelAfterPayload(line_t *line, bool upstream, tunnel_feedback_wait_t *item, void (*run)(void *),
                                    void *userdata);
/* Resume after the destination handoff and both lines' feedback.
 * A NULL destination waits only for source feedback. */
WW_MUST_USE bool tunnelAfterLinkedPayload(line_t *source, line_t *destination, bool upstream,
                                          tunnel_feedback_wait_t *item, void (*run)(void *), void *userdata);
WW_MUST_USE bool tunnelAfterReceiverPayload(tunnel_t *self, line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                            void (*run)(void *), void *userdata);
/* Wait for the selected neighbor's input gate to open and drain, plus
 * runnable work on the line. An empty gate can open without new input. */
WW_MUST_USE bool tunnelAfterNeighborGateClears(tunnel_t *self, line_t *line, bool upstream,
                                               tunnel_feedback_wait_t *item, void (*run)(void *), void *userdata);

WW_MUST_USE bool               tunnelAfterLinkedFeedback(line_t *line, line_t *companion, tunnel_feedback_wait_t *item,
                                                         void (*run)(void *), void *userdata);
WW_MUST_USE static inline bool tunnelAfterFeedback(line_t *line, tunnel_feedback_wait_t *item, void (*run)(void *),
                                                   void *userdata)
{
    return tunnelAfterLinkedFeedback(line, NULL, item, run, userdata);
}
void               tunnelCancelFeedback(tunnel_feedback_wait_t *item);
static inline bool tunnelFeedbackPending(const tunnel_feedback_wait_t *item)
{
    return item->line != NULL;
}

/* Initiate normal close for self. Pass the slot destructor, or NULL for
 * an empty slot, then return. Independent work stops immediately. Only one
 * flow frame can be using this normal slot. On another line cleanup
 * follows earlier submissions in the worker FIFO. A received Finish owns
 * its cleanup and forwards only away from the sender. */
static inline void tunnelCloseFrom(tunnel_t *self, line_t *line, TunnelSlotCleanup cleanup)
{
    self->fnCloseFrom(self, line, cleanup);
}

/* Last protocol action of a normal relay. Submit all output first, hand
 * off cleanup and return. The defaults must suffice for all queued and future
 * events in both directions. A competing local close takes priority.
 * Creators, endpoints, transforms and owners of routing or local pressure
 * must remain active. */
static inline void tunnelMakeTransparent(tunnel_t *self, line_t *line, TunnelSlotCleanup cleanup)
{
    self->fnMakeTransparent(self, line, cleanup);
}

/* Only a persistent worker packet line can skip a physical hop. Release
 * packet state before bypass. This affects every packet on this line. */
static inline void tunnelBypassLine(tunnel_t *self, line_t *line)
{
    self->fnBypassPacket(self, line);
}

/* Dispatch through self. Neighbor calls supply self as the sender even
 * when a merge has no unique static prev. A resolved target can have an
 * independent producer. Keep one stable entry per ordered stream,
 * including any private predecessors of the selected target.
 *
 * A worker executes one line at a time. Same-direction forwarding can
 * enter an idle receiver inline. Older work at that hop, a pending handoff
 * or a normal receiver anywhere on the active stack forces FIFO delivery.
 * Reversals and calls to another line always queue, including Init. Never
 * assume a queued Init has run. The current frame protects its own slot.
 * The entire outer event callback and its captured batch return before
 * FIFO service. Direct callers outside a protected operation can still
 * receive Finish before the forwarding helper returns. */

/**
 * @brief Initializes the upstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamInit(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowInit, true, NULL, NULL);
}

/* Select the callable entry of a normal branch and submit its Init. The
 * worker records the exact edge before dispatch. Later resolved calls use
 * this same entry, including any private predecessor of the target. */
static inline void tunnelSelectUpstreamInit(tunnel_t *self, line_t *line, tunnel_t *entry)
{
    assert(entry != NULL && ! line->is_packet_line);
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(entry, line, kTunnelFlowInit, true, NULL, self);
}

/**
 * @brief Send upstream Est on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamEst(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowEst, true, NULL, NULL);
}

/**
 * @brief Finalizes the upstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamFinish(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowFinish, true, NULL, NULL);
}

/**
 * @brief Handles upstream payload.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 * @param payload Pointer to the payload.
 */
static inline void tunnelUpstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowPayload, true, payload, NULL);
}

/**
 * @brief Delivers a repeatable advisory Pause upstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowPause, true, NULL, NULL);
}

/**
 * @brief Delivers a repeatable advisory Resume upstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowResume, true, NULL, NULL);
}

/**
 * @brief Send downstream Init on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamInit(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowInit, false, NULL, NULL);
}

/**
 * @brief Establishes the downstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamEst(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowEst, false, NULL, NULL);
}

/**
 * @brief Finalizes the downstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamFinish(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowFinish, false, NULL, NULL);
}

/**
 * @brief Handles downstream payload.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 * @param payload Pointer to the payload.
 */
static inline void tunnelDownstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowPayload, false, payload, NULL);
}

/**
 * @brief Delivers a repeatable advisory Pause downstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowPause, false, NULL, NULL);
}

/**
 * @brief Delivers a repeatable advisory Resume downstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self, line, kTunnelFlowResume, false, NULL, NULL);
}

/**
 * @brief Initializes the next upstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamInit(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->next, line, kTunnelFlowInit, true, NULL, self);
}

/**
 * @brief Send upstream Est to the next tunnel on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamEst(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->next, line, kTunnelFlowEst, true, NULL, self);
}

/**
 * @brief Finalizes the next upstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamFinish(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->next, line, kTunnelFlowFinish, true, NULL, self);
}

/**
 * @brief Handles the next upstream payload.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 * @param payload Pointer to the payload.
 */
static inline void tunnelNextUpstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->next, line, kTunnelFlowPayload, true, payload, self);
}

/**
 * @brief Delivers a repeatable advisory Pause toward next.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->next, line, kTunnelFlowPause, true, NULL, self);
}

/**
 * @brief Delivers a repeatable advisory Resume toward next.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->next, line, kTunnelFlowResume, true, NULL, self);
}

/**
 * @brief Send downstream Init to the previous tunnel on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamInit(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->prev, line, kTunnelFlowInit, false, NULL, self);
}

/**
 * @brief Establishes the prev downstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamEst(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->prev, line, kTunnelFlowEst, false, NULL, self);
}

/**
 * @brief Finalizes the prev downstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamFinish(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->prev, line, kTunnelFlowFinish, false, NULL, self);
}

/**
 * @brief Handles the prev downstream payload.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 * @param payload Pointer to the payload.
 */
static inline void tunnelPrevDownstreamPayload(tunnel_t *self, line_t *line, sbuf_t *payload)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->prev, line, kTunnelFlowPayload, false, payload, self);
}

/**
 * @brief Delivers a repeatable advisory Pause toward prev.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamPause(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->prev, line, kTunnelFlowPause, false, NULL, self);
}

/**
 * @brief Delivers a repeatable advisory Resume toward prev.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamResume(tunnel_t *self, line_t *line)
{
    assert(self->fnDispatchFlow != NULL);
    self->fnDispatchFlow(self->prev, line, kTunnelFlowResume, false, NULL, self);
}
