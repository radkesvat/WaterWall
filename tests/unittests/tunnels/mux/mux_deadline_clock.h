#pragma once

/* Jump to the exact original deadline before the owner runs the idle
 * sweep. The line and its table entry retain their installed times. */
static unsigned long long muxClockUs;
unsigned long long        __real_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void)
{
    return muxClockUs ? muxClockUs : __real_getHRTimeUs();
}

static void muxAdvanceToDeadline(const line_t *line)
{
    twfRequire(line->close_deadline_ms && line->close_item, "expected a registered closing deadline");
    muxClockUs = line->close_deadline_ms * 1000;
}
