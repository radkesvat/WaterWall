#pragma once

/* Shared line layout for inline line accessors and tunnel dispatch. */

#include "address_context.h"
#include "chain.h"
#include "generic_pool.h"
#include "objects/user_handle.h"
#include "wlibc.h"
#include "worker.h"

typedef atomic_u32_t line_allocation_refs_t;
#define LINE_ALLOCATION_REFS_MAX UINT32_MAX

enum
{
    kLineMaxUsers = 4,
    kLineMarkSize = 16
};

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
    uint8_t                aborting : 1;       // Overflow or worker shutdown stopped new work on this line.
    uint8_t                has_decision : 1;   // The first ordered decision is waiting for feedback or ready to run.
    uint16_t               lifetime_holds;     // Running operations plus the initial hold on raw or packet lines.
    uint16_t               participant_count;  // Attached normal slots, including transparent relays.
    uint16_t               slot_count;         // Full indexed chain, even for a line using only one branch.

    // Shared information for tunnels and socket adapters on this exact line.
    uint8_t user_count;                          // Number of occupied entries at the start of user_auths.
    uint8_t prefer_ordinary_read_upstream : 1;   // Prefer in-memory reads over splice from the listener toward next.
    uint8_t prefer_ordinary_read_downstream : 1; // Prefer in-memory reads over splice from the connector toward prev.
    uint8_t watch_eof_while_paused : 1;          // Ask TcpListener to report EOF during Pause if no data is pending.
    uint8_t fallback_mode : 1;                   // Use fallback rules when choosing and closing the TCP connection.
    uint8_t peer_write_shutdown : 1;             // The TCP peer stopped sending but may still receive.
    uint8_t wants_datagram_peer : 1;             // Ask UdpConnector to save the sender with each reply.
    uint8_t has_mark : 1;                        // A routing mark was assigned, even if all its bytes are zero.

    // Dispatch follows the same path through final cleanup, even after the creator retires.
    tunnel_t              *creator;                 // Tunnel that opened this line. NULL on raw and packet lines.
    tunnel_t              *pending_init;            // Sole normal receiver reserved until its Init leaves the FIFO.
    struct tunnel_route_s *selected_route;          // Branch or merge choices. NULL for the usual next/prev path.
    size_t                 backlog_count;           // All queued entries, including parked input, share one reference.
    size_t                 runnable_event_count;    // Queued deliveries and cleanup, excluding blocked input.
    size_t                 runnable_upstream_count; // Queued upstream events that must precede upstream Finish.

    struct buffer_budget_s        *payload_budgets;     // Two directional budgets while normal Payload is queued.
    struct line_s                 *dispatch_abort_next; // Next line in the worker's circular queue for forced cleanup.

    generic_pool_t **pools;             // Per-worker pools for returning this allocation after final release.
    struct list_head later_decisions;   // Ordered decisions waiting behind the first one.
    struct list_head feedback_waiters;  // Waiters for this backlog, including those from other lines.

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
