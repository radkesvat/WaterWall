#pragma once

#include "../../../session_flow.h"

/* Wire integers are big endian; never serialize a native C structure.
 * Header: type(1), reserved zero(3), body length(4), byte offset(8), aux(8).
 * JOIN body: random session identifier(16), lane index(2), count(2), receive window(4).
 * DATA aux is the record index; WINDOW/CLOSE/CLOSE_ACK aux is the record boundary.
 * READY offset is the receive window and aux is the connection count.
 * Every control after JOIN travels on lane zero. */
enum
{
    kStripeHeaderSize       = 24,
    kStripeJoinSize         = 48,
    kStripeJoinBodySize     = kStripeJoinSize - kStripeHeaderSize,
    kStripeMaxConnections   = 32,
    kStripeMaxFrame         = 16384,
    kStripeMinReceiveWindow = kStripeMaxFrame,
    kStripeMaxReceiveWindow = 16 * 1024 * 1024,
    kStripeFrameWindow      = 256,
    kStripeJoin             = 1,
    kStripeReady            = 2,
    kStripeData             = 3,
    kStripeWindow           = 4,
    kStripeClose            = 5,
    kStripeCloseAck         = 6,
};

/* Boundaries count all DATA bytes and records preceding them. Each missing
 * record in the receive window must occupy between one and kStripeMaxFrame bytes. */
static inline bool connectionstripeRecordGapFits(uint64_t first_index, uint64_t first_offset, uint64_t next_index,
                                                 uint64_t next_offset)
{
    if (next_index < first_index || next_offset < first_offset)
        return false;
    const uint64_t records = next_index - first_index;
    const uint64_t bytes   = next_offset - first_offset;
    return records <= kStripeFrameWindow && bytes >= records && bytes <= records * kStripeMaxFrame;
}

/* Prepare one fresh member on the source worker without dispatching Init.
 * The client creates each transport from its application. The server creates
 * the service from lane zero after the group is complete. */
typedef line_t *(*stripe_create_owned_fn)(tunnel_t *t, line_t *source);

tunnel_t *connectionstripeCreate(node_t *node, session_side_t upstream, stripe_create_owned_fn create_owned);
