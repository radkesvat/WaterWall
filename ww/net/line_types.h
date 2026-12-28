#pragma once

/* Shared line layout for inline line accessors and tunnel dispatch. */

#include "address_context.h"
#include "buffer_budget.h"
#include "chain.h"
#include "generic_pool.h"
#include "objects/user_handle.h"
#include "wlibc.h"
#include "worker.h"

typedef atomic_u32_t line_allocation_refs_t;
#define LINE_ALLOCATION_REFS_MAX UINT32_MAX

enum
{
    kLineMaxUsers   = 4,
    kLineMarkSize   = 16,
    // Both directions share these independent ceilings on a normal line.
    kLineQueueLimit     = 8U << 20,
    kLineControlReserve = 64U << 10,
    kLinePayloadLimit   = kLineQueueLimit - kLineControlReserve
};

/* A direction owns its Payload cost, even when both directions or several
 * lines share an allowance. A queued event never caches a budget pointer.
 * The line's control allowance stays separate through every rebind. */
typedef struct line_direction_s
{
    buffer_budget_t                       *budget;
    tunnel_t                              *owner;
    const struct tunnel_budget_observer_s *observer;
    size_t                                 ceiling;
    buffer_budget_cost_t                   queued;
    size_t                                 payloads;
    size_t                                 parked;
    uint64_t                               attempts;
    tunnel_t                              *finish_owner; // Observed sender, then the latest receiver of its Finish.
    void (*finish_settle)(void *context, bool delivered);
    void *finish_context;
} line_direction_t;

typedef struct line_mark_s
{
    uint8_t bytes[kLineMarkSize]; // Opaque routing label, in wire order.
} line_mark_t;

typedef struct line_user_credentials_s
{
    char *username; // Optional username copied onto this line.
    char *password; // Optional password released with the username.
} line_user_credentials_t;

typedef struct line_user_auth_s
{
    bool                    has_handle;      // This entry includes a handle, possibly the anonymous one.
    bool                    has_credentials; // A username or password was supplied, with or without a handle.
    user_handle_t           handle;          // Account or anonymous handle, meaningful when has_handle is set.
    line_user_credentials_t credentials;     // Line-owned strings for rules that match raw credentials.
} line_user_auth_t;

typedef struct routing_context_s
{
    address_context_t src_ctx;             // Source address and incoming transport.
    address_context_t dest_ctx;            // Current destination and allowed or selected transport.
    uint16_t          local_listener_port; // Port that accepted the connection or datagram.
    uint16_t          peer_source_port;    // Original sender's port, which can differ from src_ctx.port.
} routing_context_t;

/* A queued datagram owns both endpoints, including observations attached
 * to numeric addresses and names borrowed by the submitting callback. */
static inline routing_context_t routingcontextSnapshot(const routing_context_t *route)
{
    return (routing_context_t) {
        .src_ctx             = addresscontextSnapshot(&route->src_ctx),
        .dest_ctx            = addresscontextSnapshot(&route->dest_ctx),
        .local_listener_port = route->local_listener_port,
        .peer_source_port    = route->peer_source_port,
    };
}

static inline size_t routingcontextSnapshotCharge(const routing_context_t *route)
{
    return sizeof(*route) + addresscontextSnapshotNameBytes(&route->src_ctx) +
           addresscontextSnapshotNameBytes(&route->dest_ctx);
}

static inline void routingcontextReset(routing_context_t *route)
{
    addresscontextReset(&route->src_ctx);
    addresscontextReset(&route->dest_ctx);
    route->local_listener_port = 0;
    route->peer_source_port    = 0;
}

/*
 * A normal line connects the tunnels participating in one flow. A packet
 * line is shared by many packets on one worker. After publication only the
 * owner worker changes flags and tunnel slots. Other threads can hold references
 * to the allocation, so the final release must acquire earlier cleanup writes.
 */
typedef MSVC_ATTR_ALIGNED_LINE_CACHE struct line_s
{
    // A hold or an attached tunnel keeps the line alive. References can outlast both.
    line_allocation_refs_t allocation_refs;    // Atomic references keeping this allocation out of the pool.
    wid_t                  wid;                // Worker ID fixed when this line was created.
    uint8_t                is_packet_line : 1; // Set for the chain's reusable packet line on this worker.
    uint8_t                aborting : 1;       // Forced cleanup has stopped new work on this line.
    uint8_t                servicing : 1;      // The worker has removed this line for one turn.
    uint16_t               lifetime_holds;     // Running operations plus the initial hold on raw or packet lines.
    uint16_t               participant_count;  // Attached normal slots, including transparent relays.
    uint16_t               slot_count;         // Full indexed chain, even for a line using only one branch.

    // Shared information for tunnels and socket adapters on this exact line.
    uint8_t user_count;                          // Number of occupied entries at the start of user_auths.
    uint8_t prefer_ordinary_read_upstream : 1;   // Prefer in-memory reads over splice from the listener toward next.
    uint8_t prefer_ordinary_read_downstream : 1; // Prefer in-memory reads over splice from the connector toward prev.
    uint8_t watch_eof_while_paused : 1; // Change through lineSetWatchEOFWhilePaused() to wake a parked listener.
    uint8_t fallback_mode : 1;                   // Use fallback rules when choosing and closing the TCP connection.
    uint8_t peer_write_shutdown : 1;             // The TCP peer stopped sending but may still receive.
    uint8_t wants_datagram_peer : 1;             // Ask UdpConnector to save the sender with each reply.
    uint8_t has_mark : 1;                        // A routing mark was assigned, even if all its bytes are zero.

    // Dispatch follows the same path through final cleanup, even after the creator retires.
    tunnel_t                 *creator;              // Tunnel that opened this line. NULL on raw and packet lines.
    tunnel_t                 *pending_init;         // Sole fresh successor awaiting ordered Init.
    struct tunnel_route_s    *selected_route;       // Branch or merge choices. NULL for the usual next/prev path.
    size_t                    backlog_count;        // All queued entries, including parked input, share one reference.
    size_t                    runnable_event_count; // Queued deliveries and cleanup, excluding blocked input.
    struct list_node          dispatch_link;        // At most one worker queue per line.
    struct list_head         *dispatch_queue;       // Runnable, parked, pending Abort or NULL while unlinked.
    struct list_head          events;               // All queued events, in submission order.
    struct list_head          ready_receivers;      // Normal slots ordered by their earliest eligible event.
    struct list_head          actions;              // Input discards and competing closes.
    uint64_t                  next_sequence;
    uint64_t                  close_deadline_ms;
    struct local_idle_item_s *close_item;
    unsigned                  blocked_inputs;
    buffer_budget_t           default_budget;
    line_direction_t          directions[2];

    generic_pool_t **pools;            // Per-worker pools for returning this allocation after final release.
    struct list_head progress_slots;   // At most one entry per interested receiver.
    struct list_node progress_link;    // A line with pending progress is either ready or parked.
    bool             progress_ready;

    routing_context_t routing_context;           // Source, destination, transport and ports for this flow or packet.
    line_mark_t       mark;                      // Optional 16-byte routing label, valid when has_mark is set.
    line_user_auth_t  user_auths[kLineMaxUsers]; // User identities and credentials recorded by authentication layers.

    // WW owns the phase bytes and optional dispatch pointers. Protocol reservations start at lineStateOffset().
    uint8_t slot_storage[];
} GNU_ATTR_ALIGNED_LINE_CACHE line_t;

struct line_slot_extra_s;

/* Pack the two arrays separately so a phase byte never costs a whole
 * pointer's worth of padding. The first protocol slot starts on a cache line. */
static inline size_t lineSlotExtraOffset(uint16_t slot_count)
{
    return ALIGN2(offsetof(line_t, slot_storage) + slot_count, sizeof(struct line_slot_extra_s *));
}

static inline size_t lineStateOffset(uint16_t slot_count)
{
    return ALIGN2(lineSlotExtraOffset(slot_count) + slot_count * sizeof(struct line_slot_extra_s *), kCpuLineCacheSize);
}

static inline size_t lineRunnableEventCount(const line_t *line)
{
    return line->runnable_event_count;
}
