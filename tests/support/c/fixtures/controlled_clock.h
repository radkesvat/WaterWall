#pragma once

#include "wdef.h"

/* Include in one translation unit of a fixture linked with --wrap=getHRTimeUs.
 * Only the calling thread sees the override. Zero restores the real clock.
 * Advance the loop separately when testing a cached timestamp or timer. */
static thread_local uint64_t twf_clock_ms;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return twf_clock_ms ? twf_clock_ms * 1000U : __real_getHRTimeUs();
}

static inline uint64_t twfRealTimeMS(void)
{
    return __real_getHRTimeUs() / 1000U;
}

static inline void twfSetTimeMS(uint64_t ms)
{
    twf_clock_ms = ms;
}
