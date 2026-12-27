#pragma once

#include "tunnel.h"

enum
{
    kHttpOutputQuantum = 64
};

/* A span may require several buffers. Charge one turn entry only after
 * it has been completely copied and submitted. */
static inline bool httpOutputAtLimit(size_t written, unsigned entries)
{
    return written >= kTunnelPayloadHandoffBytes || entries >= kHttpOutputQuantum;
}
