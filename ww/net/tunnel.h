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
#include "topology.h"
#include "tunnel_admission.h"
#include "tunnel_flow.h"
#include "tunnel_input.h"
#include "tunnel_wake.h"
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
    kTunnelLineStateAlignment = 32
};

typedef void (*TunnelStatusCb)(tunnel_t *);
typedef void (*TunnelLifecycleCb)(tunnel_t *, const ww_lifecycle_context_t *context);
typedef void (*TunnelWorkerLifecycleCb)(tunnel_t *, wid_t wid, const ww_lifecycle_context_t *context);
/* Optional startup hooks. Describe only this instance's special connections.
 * Validation sees the final solved and indexed topology and cannot change it. */
typedef bool (*TunnelDescribeFn)(tunnel_t *, topology_t *);
typedef bool (*TunnelValidateTopologyFn)(const tunnel_t *);
/* On a normal line Init travels upstream and Est travels downstream.
 * Only worker packet lines can use the other two lifecycle directions. */
typedef enum tunnel_flow_kind_e
{
    kTunnelFlowInit,
    kTunnelFlowEst,
    kTunnelFlowFinish,
    kTunnelFlowPayload,
    kTunnelPacketPause,
    kTunnelPacketResume
} tunnel_flow_kind_t;

typedef void (*TunnelFlowRoutineInit)(tunnel_t *, line_t *line);
typedef input_result_t (*TunnelFlowRoutinePayload)(tunnel_t *, line_t *line, input_t *input);
typedef void (*TunnelPayloadSender)(tunnel_t *, line_t *line, sbuf_t *payload);
/* Report transport readiness through Est, including for a reused connection.
 * Est can repeat. Each tunnel keeps any one-time guard in its own line state. */
typedef void (*TunnelFlowRoutineEst)(tunnel_t *, line_t *line);
/* A normal Finish handler sends any remaining output on the open edge
 * and returns. WW forwards Finish once and retires the slot, unless the
 * handler calls tunnelDeferFinish(). Packet Finish keeps its role-specific
 * forwarding, absorption or fatal policy. */
typedef void (*TunnelFlowRoutineFinish)(tunnel_t *, line_t *line);
typedef enum
{
    kLineCleanupNormal,
    kLineCleanupAbort
} line_cleanup_reason_t;

/* Register once for every owned or borrowed normal slot with resources.
 * Release the resources and zero the aligned state. Admission to this slot
 * is closed. Detach shared associations before calling out on other lines. */
typedef void (*TunnelLineCleanup)(tunnel_t *, line_t *, line_cleanup_reason_t);
/* Repeatable advisory events exist only on worker packet lines. */
typedef void (*TunnelPacketSignalFn)(tunnel_t *, line_t *line);
typedef splice_retcode_t (*TunnelFlowRoutineSplice)(tunnel_t *, line_t *line, int pipe_fd, size_t len);

/* Context read during stream startup. A pre-opened TCP line has no
 * application identity, payload, source, mark or inherited destination. */
enum tunnel_startup_field
{
    kStartupDestinationAddress = 1 << 0,
    kStartupDestinationPort    = 1 << 1,
    kStartupDestination        = kStartupDestinationAddress | kStartupDestinationPort,
    kStartupApplication        = 1 << 2,
    kStartupPayload            = 1 << 3 // Opening bytes generated before application data or transport Est.
};

/* Declare from parsed settings before topology validation. Check needs
 * before adding fields guaranteed to reach the next Init on this line. */
typedef struct tunnel_startup_context_s
{
    uint8_t needs;
    uint8_t provides;
    bool    copies_destination; // A separate output line inherits the input address and port.
    uint8_t tcp_carrier_inputs; // Accepted transports when TCP keeps its target and UDP opens a fresh TCP line.
    bool    opens_all_branches; // Each distinct branch is required during startup.
} tunnel_startup_context_t;

/*
 * External nodes use this layout for callbacks and inline state access.
 * Update the external-node ABI revision for incompatible layout changes.
 * chain_index selects the host dispatch slot. lstate_offset is measured
 * from the start of the line's separate protocol reservations.
 */
struct tunnel_s
{
    tunnel_t       *next, *prev;
    tunnel_chain_t *chain;
    uint32_t        tstate_size;
    uint32_t        lstate_size;
    uint32_t        lstate_offset;
    uint16_t        chain_index;
    bool            is_pipe_wrapper;
    bool            separate_input_lines;  // Ordinary next always starts on a separate line.
    bool            separate_branch_lines; // Alternate entries always start on separate lines.
    tunnel_startup_context_t startup;
    // Largest indivisible input prefix per direction. Fixed before chain finalization.
    size_t required_input_upstream, required_input_downstream;

    // Borrow this slot's upstream input. Onward delivery goes toward next.
    TunnelFlowRoutinePayload fnPayloadU;
    // Borrow this slot's downstream input. Onward delivery goes toward prev.
    TunnelFlowRoutinePayload fnPayloadD;
    // Handle upstream line initialization toward next; initialize this tunnel's per-line state.
    TunnelFlowRoutineInit fnInitU;
    // Packet lines only. Handle downstream initialization toward prev.
    TunnelFlowRoutineInit fnInitD;
    // Handle Finish from prev. The edge toward prev is already closed.
    TunnelFlowRoutineFinish fnFinishU;
    // Handle Finish from next. The edge toward next is already closed.
    TunnelFlowRoutineFinish fnFinishD;
    TunnelLineCleanup       onLineCleanup;
    TunnelPacketSignalFn    fnPacketPauseU, fnPacketPauseD;
    TunnelPacketSignalFn    fnPacketResumeU, fnPacketResumeD;
    // One requested job per normal slot and data direction. Recheck on entry.
    TunnelProgressFn onRetryUpstream, onRetryDownstream;
    // Optional, coalesced delivery of this slot's requested protocol notifications.
    TunnelProgressFn onProtocolProgress;
    // Packet lines only. Handle an upstream establishment notification toward next.
    TunnelFlowRoutineEst fnEstU;
    // Handle a downstream establishment notification; onward notification goes toward prev.
    TunnelFlowRoutineEst fnEstD;

    TunnelDescribeFn         onDescribe;
    TunnelValidateTopologyFn onValidateTopology;
    // Prepare chain-dependent resources and queue required packet initialization.
    TunnelStatusCb onPrepare;
    // Activate producers after preparation has succeeded for every configuration.
    TunnelStatusCb onStart;
    // Main thread: close admission and request producer stop without blocking; preserve resources needed for drain.
    TunnelLifecycleCb onQuiesceRequest;
    // Each owner worker: ordinary dispatch is closed and managed wakes are revoked.
    // Detach independent timers, watchers and callback sources before acknowledging quiescence.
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

/* Low-level binding for hand-built fixtures. Production tunnels declare
 * connections using topology.h during onDescribe. */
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
 * @brief Complete normal Finish on return, or forward packet Finish upstream.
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
 * @param input Borrowed receiving view.
 */
input_result_t tunnelDefaultUpstreamPayload(tunnel_t *self, line_t *line, input_t *input);

/**
 * @brief Default upstream pause function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelPacketDefaultUpstreamPause(tunnel_t *self, line_t *line);

/**
 * @brief Default upstream resume function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelPacketDefaultUpstreamResume(tunnel_t *self, line_t *line);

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
 * @brief Complete normal Finish on return, or forward packet Finish downstream.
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
 * @param input Borrowed receiving view.
 */
input_result_t tunnelDefaultDownstreamPayload(tunnel_t *self, line_t *line, input_t *input);

/**
 * @brief Default downstream pause function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelPacketDefaultDownstreamPause(tunnel_t *self, line_t *line);

/**
 * @brief Default downstream resume function.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
void tunnelPacketDefaultDownstreamResume(tunnel_t *self, line_t *line);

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

static inline const void *tunnelGetConstState(const tunnel_t *self)
{
    return self->state;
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

/* WW writes these bytes. A pending cleanup closes independent admission
 * immediately, while already ordered events still use the protocol. */
enum
{
    kLineSlotFresh = 0,
    kLineSlotActive,
    kLineSlotRetiring,
    kLineSlotDeferred,
    kLineSlotTransparent,
    kLineSlotRetired
};

static inline uint8_t lineSlotPhase(const line_t *line, const tunnel_t *t)
{
    assert(line != NULL && t != NULL && t->chain_index < line->slot_count);
    return line->slot_storage[t->chain_index];
}

/* Packet slots go directly from fresh to bypassed (retired). */
static inline bool tunnelIsEnabledForLine(const tunnel_t *t, const line_t *line)
{
    const uint8_t phase = lineSlotPhase(line, t);
    return phase != kLineSlotTransparent && phase != kLineSlotRetired;
}

/* A transparent relay still owes forwarding and retirement on Finish. */
static inline bool lineTunnelIsAttached(const line_t *line, const tunnel_t *t)
{
    const uint8_t phase = lineSlotPhase(line, t);
    return phase != kLineSlotFresh && phase != kLineSlotRetired;
}

static inline bool tunnelIsTransparentForLine(const tunnel_t *t, const line_t *line)
{
    return lineSlotPhase(line, t) == kLineSlotTransparent;
}

/* Inspect the neighbor selected at Init, including transparent slots and
 * merges. An unselected edge or a receiver still awaiting Init returns
 * false. Attachment alone does not establish Payload admission or delivery. */
bool tunnelNeighborIsAttached(tunnel_t *self, line_t *line, bool upstream);

/* Start the ordinary close deadline now when a bridge has received EOF
 * but still owns bytes preceding it. Finish the ordered close after the
 * last handoff. This never renews an existing deadline. */
WW_MUST_USE bool tunnelStartCloseDeadline(tunnel_t *self, line_t *line);

/* Last action on this normal slot. WW runs the registered cleanup and
 * orders Finish toward each initialized neighbor. */
void tunnelCloseFrom(tunnel_t *self, line_t *line);

/* Last protocol action of a normal middle hop. The defaults must cover
 * every queued and future event along the line's selected edges. */
void tunnelMakeTransparent(tunnel_t *self, line_t *line);

/* Stop work immediately. Forced cleanup waits for active callbacks. */
void tunnelFailLine(tunnel_t *self, line_t *line);
void tunnelFailLineWithCause(tunnel_t *self, line_t *line, line_failure_t cause, int error);

/* Explicit promises on one selected TCP stream. A relay can abandon
 * uploads without signaling independent success. Only the protocol
 * owning a live, uncommitted request may answer. Set before the next Init. */
typedef enum
{
    kOpenFailureStop,
    kOpenFailureRelay,
    kOpenFailureAnswer
} tunnel_open_failure_role_t;

void tunnelSetOpenFailureRole(tunnel_t *self, line_t *line, tunnel_open_failure_role_t role);

/* Endpoint only, on a proven DNS, setup or dial failure before any
 * application write. Detach terminal I/O first. True owns settlement
 * (including a competing Abort), so return immediately. On false apply
 * the original failure policy. Either result records the diagnosis. */
WW_MUST_USE bool tunnelTryRejectOpen(tunnel_t *self, line_t *line, line_failure_t cause, int error);

/* Only the answering slot's downstream Finish sees the opening result. */
line_failure_t tunnelOpenFailure(tunnel_t *self, line_t *line);

/* Borrow this slot's delivered input for the current protected callback,
 * including Finish and authorized drains. Neither view survives return.
 * The snapshots are also available on the owning worker between calls. */
input_t *tunnelInput(tunnel_t *self, line_t *line, bool upstream);
bool     tunnelInputHasItem(tunnel_t *self, line_t *line, bool upstream);
size_t   tunnelInputBytes(tunnel_t *self, line_t *line, bool upstream);

/* Resume a blocked handler once on the next protected turn. Repeated
 * wakes coalesce. Yield requests such a turn from the handler itself,
 * before it returns kInputBlocked with runnable work still in the view. */
void tunnelResumeInput(tunnel_t *self, line_t *line, bool upstream);
void tunnelYieldInput(tunnel_t *self, line_t *line, bool upstream);

/* Include retained input that can drain without new bytes (e.g. on a
 * timer) in producer watermarks. Incomplete prefixes remain charged but
 * must stay out of those watermarks. */
void tunnelSetInputDrainable(tunnel_t *self, line_t *line, bool upstream, bool drainable);

/* Defer once from a normal Finish handler. Keep the exact drain wakes live.
 * Complete on the owner worker as the last action on this slot. This
 * revokes drain entry immediately, even if a required Init still needs
 * the slot attached. */
void tunnelDeferFinish(tunnel_t *self, line_t *line);
void tunnelCompleteFinish(tunnel_t *self, line_t *line);

static inline bool tunnelFinishIsDeferred(tunnel_t *self, line_t *line)
{
    return ! line->aborting && lineSlotPhase(line, self) == kLineSlotDeferred;
}

/* Finish the named side now and retain the opposite side for a drain. */
void tunnelCloseSide(tunnel_t *self, line_t *line, bool upstream);

/* Independent root available, regardless of queued events or admission. */
bool tunnelDispatchCanStartRoot(const line_t *line);

/* Owner worker. Query admission for a linked owner before using its work.
 * This does not enter a frame. Use tunnelRunRoot or tunnelRunCallback
 * for independent normal-line protocol entry. */
bool tunnelDispatchAdmitCallback(line_t *line, tunnel_t *owner);

/* Owner worker. Check only expiry and Abort for an otherwise authorized
 * operation, such as a write retry during Finish. Both helpers request
 * Abort on expiry even before the table sweep. Neither holds a reference. */
bool tunnelDispatchHasTime(line_t *line);

/* Owner worker, normal lines only. Has close permanently sealed this
 * output edge? A pending Init, pressure or deadline alone cannot seal it.
 * This only observes the edge. The caller still needs normal admission. */
bool tunnelOutputSealed(tunnel_t *self, line_t *line, bool upstream);

/* Normal streams only. Look through transparent or explicitly declared
 * relays for a sealed output. This never changes admission or Finish order. */
bool tunnelStreamReaderGone(tunnel_t *self, line_t *line, bool upstream);

/* Use when a decision depends on an open edge, including a submitted Init.
 * Requests Abort on expiry. Use tunnelOutputOpen for a pure readiness probe.
 * Ordinary forwarding already checks the edge at submission. */
bool tunnelCanSend(tunnel_t *self, line_t *line, bool upstream);

/* Owner-worker endpoint service. Seal on read or in-band EOF and give
 * the endpoint its Finish turn behind accepted writes in this input. */
void     tunnelCloseAfterInput(tunnel_t *self, line_t *line, bool upstream);
uint64_t tunnelFinishTimeMS(tunnel_t *self, line_t *line);

/* A pair can depend on terminal delivery at the far endpoint. After
 * registration WW follows this sender's Finish on delivery and settles
 * once, even if the submitting slot retires before the result. */
WW_MUST_USE bool tunnelFinishDelivery(tunnel_t *self, line_t *line, bool upstream,
                                      void (*done)(void *context, bool delivered), void *context);

/* Only a persistent worker packet line can skip a physical hop. Release
 * packet state before bypass. This affects every packet on this line. */
void tunnelBypassLine(tunnel_t *self, line_t *line);

/* Runtime entry point for the directional helpers below.
 * Neighbor calls supply the actual producer as self, even when a merge
 * has no unique static prev. Never borrow another tunnel's identity to
 * submit input. Resolved calls name the receiver, including for self
 * submissions and independent producers. Keep one stable entry per
 * ordered stream, including any private predecessors of the selected target.
 *
 * On a normal line, forward Payload and downstream Est
 * directly. WW refuses new submissions across a sealed edge and takes
 * ownership of each Payload even on refusal. Earlier accepted writes
 * retain their order. A caller that needs admission uses tunnelSubmitPayload.
 *
 * A packet Payload that cannot run inline must fit the worker's queue
 * limits for its direction. WW recycles excess packets and keeps the
 * shared line open. Packet controls consume neither limit.
 *
 * A worker executes one line at a time. Same-direction forwarding can
 * enter an idle receiver inline. Older work at that hop, a pending handoff
 * or a normal receiver anywhere on the active stack forces queued delivery.
 * Calls to another line always queue, including Init. Reversals queue
 * except when inputForwardAcrossPair continues a packet on an idle path.
 * Never assume a queued Init has run. The current frame protects its own slot.
 * The entire outer event callback and its captured batch return before
 * round-robin service. Direct callers outside a protected operation can still
 * receive Finish before the forwarding helper returns. */
void tunnelDispatchFlow(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                        tunnel_t *sender);

/**
 * @brief Initializes the upstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamInit(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelFlowInit, true, NULL, NULL);
}

/* Select the callable entry of a normal branch and submit its Init. The
 * worker records the exact edge before dispatch. Later resolved calls use
 * this same entry, including any private predecessor of the target. */
static inline void tunnelSelectUpstreamInit(tunnel_t *self, line_t *line, tunnel_t *entry)
{
    assert(entry != NULL && ! line->is_packet_line);
    tunnelDispatchFlow(entry, line, kTunnelFlowInit, true, NULL, self);
}

/**
 * @brief Send upstream Est on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamEst(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelFlowEst, true, NULL, NULL);
}

/**
 * @brief Deliver upstream Finish on a worker packet line. WW orders normal Finish.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelUpstreamFinish(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelFlowFinish, true, NULL, NULL);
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
    tunnelDispatchFlow(self, line, kTunnelFlowPayload, true, payload, NULL);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Pause upstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketUpstreamPause(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelPacketPause, true, NULL, NULL);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Resume upstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketUpstreamResume(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelPacketResume, true, NULL, NULL);
}

/**
 * @brief Send downstream Init on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamInit(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelFlowInit, false, NULL, NULL);
}

/**
 * @brief Establishes the downstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamEst(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelFlowEst, false, NULL, NULL);
}

/**
 * @brief Deliver downstream Finish on a worker packet line. WW orders normal Finish.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelDownstreamFinish(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelFlowFinish, false, NULL, NULL);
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
    tunnelDispatchFlow(self, line, kTunnelFlowPayload, false, payload, NULL);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Pause downstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketDownstreamPause(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelPacketPause, false, NULL, NULL);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Resume downstream.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketDownstreamResume(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self, line, kTunnelPacketResume, false, NULL, NULL);
}

/**
 * @brief Initializes the next upstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamInit(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->next, line, kTunnelFlowInit, true, NULL, self);
}

/**
 * @brief Send upstream Est to the next tunnel on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamEst(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->next, line, kTunnelFlowEst, true, NULL, self);
}

/**
 * @brief Forward upstream Finish to the next packet-line hop.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelNextUpstreamFinish(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->next, line, kTunnelFlowFinish, true, NULL, self);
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
    tunnelDispatchFlow(self->next, line, kTunnelFlowPayload, true, payload, self);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Pause toward next.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketNextUpstreamPause(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->next, line, kTunnelPacketPause, true, NULL, self);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Resume toward next.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketNextUpstreamResume(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->next, line, kTunnelPacketResume, true, NULL, self);
}

/**
 * @brief Send downstream Init to the previous tunnel on a worker packet line only.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamInit(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->prev, line, kTunnelFlowInit, false, NULL, self);
}

/**
 * @brief Establishes the prev downstream line.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamEst(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->prev, line, kTunnelFlowEst, false, NULL, self);
}

/**
 * @brief Forward downstream Finish to the previous packet-line hop.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPrevDownstreamFinish(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->prev, line, kTunnelFlowFinish, false, NULL, self);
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
    tunnelDispatchFlow(self->prev, line, kTunnelFlowPayload, false, payload, self);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Pause toward prev.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketPrevDownstreamPause(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->prev, line, kTunnelPacketPause, false, NULL, self);
}

/**
 * @brief Packet lines only. Delivers a repeatable advisory Resume toward prev.
 *
 * @param self Pointer to the tunnel.
 * @param line Pointer to the line.
 */
static inline void tunnelPacketPrevDownstreamResume(tunnel_t *self, line_t *line)
{
    tunnelDispatchFlow(self->prev, line, kTunnelPacketResume, false, NULL, self);
}
