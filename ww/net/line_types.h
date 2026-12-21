#pragma once

/* Shared line layout for inline line accessors and tunnel dispatch. */

#include "address_context.h"
#include "chain.h"
#include "generic_pool.h"
#include "objects/user_handle.h"
#include "wlibc.h"
#include "worker.h"

typedef atomic_u32_t line_refc_t;
#define LINE_REFC_MAX UINT32_MAX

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
typedef struct line_s
{
    // A hold or an attached tunnel keeps the line alive. References can outlast both.
    line_refc_t refc;               // Atomic references keeping this allocation out of the pool.
    wid_t       wid;                // ID of the worker that owns this line for its entire lifetime.
    uint8_t     is_packet_line : 1; // Set for the chain's reusable packet line on this worker.
    uint8_t     aborting : 1;       // Overflow or worker shutdown has stopped new work on the whole line.
    uint8_t     init_queued : 1;    // A queued Init reserves the next hop until delivery or cancellation.
    uint16_t    lifetime_holds;     // Active operations plus the initial hold on a raw or packet line.

    // Shared information for tunnels and socket adapters on this exact line.
    uint8_t user_count;                 // Number of occupied entries at the start of user_auths.
    uint8_t established : 1;            // Transport readiness was recorded. Protocol setup may still be pending.
    uint8_t prefer_ordinary_read_u : 1; // Prefer in-memory reads over splice from the listener toward next.
    uint8_t prefer_ordinary_read_d : 1; // Prefer in-memory reads over splice from the connector toward prev.
    uint8_t watch_paused_eof : 1;       // Ask the listener to detect disconnects even while reads are paused.
    uint8_t fallback_mode : 1;          // Use fallback rules when choosing and closing the TCP connection.
    uint8_t peer_write_shutdown : 1;    // TCP half-close confirmed. The peer stopped sending and may still receive.
    uint8_t wants_datagram_peer : 1;    // Ask UdpConnector to save each reply's sender in reserved buffer space.
    uint8_t has_mark : 1;               // A routing mark was assigned, even if all its bytes are zero.

    // Dispatch follows the same path through final cleanup, even after the creator retires.
    tunnel_t              *creator;           // Tunnel that opened the normal line. NULL on raw and packet lines.
    struct tunnel_route_s *selected_route;    // Branch or merge choices. NULL when the usual next/prev links suffice.
    size_t                 dispatch_pending;  // Queued deliveries and cleanup requests, excluding blocked input.
    size_t                 dispatch_upstream; // Queued upstream events that must precede upstream Finish.

    struct tunnel_payload_state_s *payloads;            // Optional queue budgets and blocked input for each direction.
    struct line_s                 *dispatch_abort_next; // Next line in the worker's circular queue for forced cleanup.

    // Each tunnel's chain_index selects one bit in each mask.
    uint64_t active_tunnels_mask[kTunnelMaskWordCount];   // Enabled protocol handlers, or packet hops still in use.
    uint64_t attached_tunnels_mask[kTunnelMaskWordCount]; // Normal participants, including transparent relays.

    generic_pool_t **pools;     // Per-worker pools for this chain, used to return the allocation on final release.
    struct list_head decisions; // Callbacks awaiting their turn to make a decision for this line, in request order.
    struct list_head feedback;  // Decisions waiting for this line's backlog, possibly owned by another line.

    routing_context_t routing_context;           // Source, destination, transport and ports for this flow or packet.
    line_mark_t       mark;                      // Optional 16-byte routing label, valid when has_mark is set.
    line_user_auth_t  user_auths[kLineMaxUsers]; // User identities and credentials recorded by authentication layers.

    // Private storage follows the header. Each tunnel's lstate_offset counts bytes from this base.
    MSVC_ATTR_ALIGNED_LINE_CACHE uint8_t tunnels_line_state[] GNU_ATTR_ALIGNED_LINE_CACHE;
} line_t;

static inline size_t linePendingDispatchCount(const line_t *line)
{
    return line->dispatch_pending;
}
