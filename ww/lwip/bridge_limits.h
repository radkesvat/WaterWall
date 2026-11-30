#pragma once

#include "wconfig.h"

#include <stdint.h>

/* Extra per-flow payload that can arrive before producer Pause takes effect. */
static inline uint32_t wwLwipBridgePendingDeliveryHeadroom(enum ram_profiles_e profile)
{
    const uint32_t mib = 1024U * 1024U;
    if (profile >= kRamProfileL2Memory)
        return 16U * mib;
    if (profile >= kRamProfileL1Memory)
        return 12U * mib;
    if (profile >= kRamProfileM2Memory)
        return 8U * mib;
    if (profile >= kRamProfileM1Memory)
        return 4U * mib;
    return 2U * mib;
}
