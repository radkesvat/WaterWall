#pragma once

typedef enum mux_idle_timer_stop_e
{
    kMuxIdleTimerNoStop,
    kMuxIdleTimerStopBeforeAdmission,
    kMuxIdleTimerStopAfterAdmission,
} mux_idle_timer_stop_t;

static mux_idle_timer_stop_t stop_during_idle_timer_add;
static void (*check_before_idle_timer_add)(void);

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    const mux_idle_timer_stop_t stop = stop_during_idle_timer_add;
    if (stop == kMuxIdleTimerNoStop)
        return __real_wtimerAdd(loop, cb, timeout_ms, repeat);

    stop_during_idle_timer_add = kMuxIdleTimerNoStop;
    twfRequire(repeat == INFINITE && wloopNormalDispatchAllowed(loop), "idle timer reached add with admission closed");
    if (check_before_idle_timer_add != NULL)
        check_before_idle_timer_add();
    if (stop == kMuxIdleTimerStopBeforeAdmission)
        twfRequire(wloopRequestQuiesce(loop), "failed to publish stop before idle timer admission");

    wtimer_t *timer = __real_wtimerAdd(loop, cb, timeout_ms, repeat);
    twfRequire((timer != NULL) == (stop == kMuxIdleTimerStopAfterAdmission),
               "idle timer returned unexpected admission");
    if (stop == kMuxIdleTimerStopAfterAdmission)
        twfRequire(wloopRequestQuiesce(loop), "failed to publish stop after idle timer admission");
    return timer;
}
