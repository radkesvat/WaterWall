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
    uint8_t bytes[kLineMarkSize];
} line_mark_t;

typedef struct line_user_credentials_s
{
    char *username;
    char *password;
} line_user_credentials_t;

typedef struct line_user_auth_s
{
    bool                    has_handle;
    bool                    has_credentials;
    user_handle_t           handle;
    line_user_credentials_t credentials;
} line_user_auth_t;

typedef struct routing_context_s
{
    address_context_t src_ctx;
    address_context_t dest_ctx;
    uint16_t          local_listener_port;
    uint16_t          peer_source_port;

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
 * Each line belongs to one worker. PipeTunnel creates a separate line on the
 * destination worker. A foreign thread may release a physical reference, so
 * the final decrement must acquire teardown writes from earlier releases.
 *
 * A blocked writer signals Pause toward the source. Receivers track their
 * own pressure and admission limits independently on each side.
 */
typedef struct line_s
{
    line_refc_t       refc;
    bool              alive;
    wid_t             wid;
    bool              watch_paused_eof; // A waiting source still needs transport closure notifications.
    uint8_t           aborting : 1;     // Forced worker cleanup only. Ordinary Finish retires individual participants.
    uint8_t           dispatch_bypass_changed : 1; // Packet route index only.
    uint8_t           has_retiring_slots : 1;      // Check active and queued cleanup until the line is idle.
    uint8_t           has_selected_edges : 1;      // One or more non-reciprocal edges on this normal line.
    uint8_t           init_queued : 1;             // A normal path has only one open end to extend.
    uint64_t          active_tunnels_mask[kTunnelMaskWordCount]; // Protocol enabled on normal lines, route on packets.
    line_user_auth_t  user_auths[kLineMaxUsers];
    uint8_t           user_count;
    uint8_t           established : 1;
    uint8_t           prefer_ordinary_read_u : 1;
    uint8_t           prefer_ordinary_read_d : 1;
    uint8_t           fallback_mode : 1;
    uint8_t           peer_write_shutdown : 1;
    uint8_t           has_mark : 1;
    uint8_t           is_packet_line : 1;
    uint8_t           wants_datagram_peer : 1; // The owner reserves reply headroom for the sender.
    uint16_t          dispatch_depth;          // Lifetime holds, including close and forced cleanup outside callbacks.
    size_t            dispatch_pending;        // All queued deliveries and ordered cleanup notifications.
    size_t            dispatch_upstream;       // Upstream flow events, including pending Init.
    routing_context_t routing_context;

    generic_pool_t **pools;
    line_mark_t      mark;
    uint64_t         live_tunnels_mask[kTunnelMaskWordCount]; // Participants still responsible for cleanup.
    tunnel_t        *dispatch_owner;
    struct line_s   *dispatch_abort_next; // Intrusive list of lines to settle during worker drain.
    struct list_head decisions;           // Ordered owner decisions. Only the first can run.
    struct list_head feedback;            // Decisions waiting for this backlog, including those on a linked line.

    // Each tunnel's lstate_offset is a byte offset from this cache-aligned base.
    MSVC_ATTR_ALIGNED_LINE_CACHE uint8_t tunnels_line_state[] GNU_ATTR_ALIGNED_LINE_CACHE;

} line_t;

static inline size_t linePendingDispatchCount(const line_t *line)
{
    return line->dispatch_pending;
}
