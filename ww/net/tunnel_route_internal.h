#pragma once

/* Private to normal-line dispatch. Fix the selected path at Init submission,
 * then follow the same edges through retirement and forced cleanup. */
#include "line.h"
#include "loggers/internal_logger.h"

/* The route follows the phase and transport byte arrays. Keep it
 * separate from dispatch slots, which can reset while a line is live. */
typedef struct line_route_slot_s
{
    uint16_t prev, next; // chain_index + 1, or zero for an unselected edge.
} line_route_slot_t;

static_assert(kMaxChainLen <= UINT16_MAX, "selected links must encode every chain index plus one");

static inline size_t lineRouteOffset(uint16_t slot_count)
{
    return ALIGN2(offsetof(line_t, slot_storage) + 2U * slot_count, _Alignof(line_route_slot_t));
}

static inline size_t lineSlotMetadataEnd(uint16_t slot_count)
{
    return lineRouteOffset(slot_count) + sizeof(line_route_slot_t) * slot_count;
}

/* Configured neighbors supply candidates for Init only. A retired slot
 * still connects its selected peers for Finish and forced cleanup. */
static inline tunnel_t *lineNeighbor(const line_t *line, const tunnel_t *self, bool upstream)
{
    assert(lineHasNormalSlot(line, self));
    const line_route_slot_t *route = (const void *) ((const uint8_t *) line + lineRouteOffset(line->slot_count));
    const line_route_slot_t *slot  = &route[self->chain_index];
    const uint16_t           link  = upstream ? slot->next : slot->prev;
    assert(link <= line->slot_count);
    return link ? line->creator->chain->tunnels.tuns[link - 1U] : NULL;
}

/* One transport byte per incoming edge, indexed by its upstream receiver.
 * The reverse direction sees that same edge, even after a converter has
 * published an unrelated offer farther along this line. */
void lineCaptureInputTransport(line_t *line, tunnel_t *receiver);

static inline uint8_t lineInputTransport(const line_t *line, tunnel_t *self, bool upstream)
{
    if (line->is_packet_line)
        return kAddressContextTransportNone;
    const tunnel_t *receiver = upstream ? self : lineNeighbor(line, self, true);
    if (receiver == NULL)
        return kAddressContextTransportNone;
    assert(receiver->chain_index < line->slot_count);
    return line->slot_storage[line->slot_count + receiver->chain_index];
}

static inline bool lineInputIsStream(const line_t *line, tunnel_t *self, bool upstream)
{
    return lineInputTransport(line, self, upstream) == kAddressContextTransportTcp;
}

static inline bool lineInputIsDatagram(const line_t *line, tunnel_t *self, bool upstream)
{
    return lineInputTransport(line, self, upstream) == kAddressContextTransportUdp;
}

static inline bool freshSlot(const line_t *line, const tunnel_t *t)
{
    return lineSlotPhase(line, t) == kLineSlotFresh;
}

/* Selection fixes the route before the call can queue or enter a callback.
 * Only actual delivery attaches the destination. A pending Init already
 * reserves the single open end, even if it is the default branch. */
static inline bool selectEdge(line_t *line, tunnel_t *from, tunnel_t *to)
{
    if (from == NULL || to == NULL)
        return false;

    if (UNLIKELY(! lineHasNormalSlot(line, from) || ! lineHasNormalSlot(line, to)))
    {
        LOGF("Normal Init does not belong to this line's finalized chain");
        abortProgramNow(1);
    }
    line_route_slot_t *route = (void *) ((uint8_t *) line + lineRouteOffset(line->slot_count));
    if (lineSlotPhase(line, from) != kLineSlotActive || route[from->chain_index].next || ! freshSlot(line, to))
        return false;

    // A queued Init already occupies its predecessor's next link.
    // Install both links before transport capture can walk back.
    assert(! line->pending_init && ! route[to->chain_index].prev);
    route[from->chain_index].next = to->chain_index + 1U;
    route[to->chain_index].prev   = from->chain_index + 1U;
    lineCaptureInputTransport(line, to);
    return true;
}

/* Clear transports and links together. Retired phases survive until reuse. */
static inline void clearRoute(line_t *line)
{
    const size_t start = offsetof(line_t, slot_storage) + line->slot_count;
    memoryZero((uint8_t *) line + start, lineSlotMetadataEnd(line->slot_count) - start);
}
