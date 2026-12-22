#pragma once

#include "tunnel.h"

enum
{
    kHttpOutputQuantum = 64
};

/* Check between complete nghttp2 spans or response pieces. A single
 * span may require several wire buffers. The writer handles transport
 * pressure, final output and scheduling the next turn. */
static inline bool httpOutputShouldYield(const line_t *wire, bool upstream, size_t written, unsigned entries)
{
    return tunnelDeliveryPending(wire, upstream) || written >= kTunnelPayloadHandoffBytes ||
           entries >= kHttpOutputQuantum;
}
