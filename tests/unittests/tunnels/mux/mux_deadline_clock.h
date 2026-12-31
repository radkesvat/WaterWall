#pragma once

#include "fixtures/managed_lines.h"

/* Jump to the original closing deadline before the owner runs the idle sweep. */
static unsigned long long muxClockUs;
unsigned long long        __real_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void)
{
    return muxClockUs ? muxClockUs : __real_getHRTimeUs();
}

static void muxAdvanceToDeadline(const line_t *line)
{
    twfRequire(lineHasCloseDeadline(line), "expected a registered closing deadline");
    muxClockUs = twfCloseDeadlineMS(line) * 1000;
}
