#include "ProxyClientCommon/first_payload_window.h"

static uint32_t firstPayloadRemainingMs(uint64_t deadline_us, uint64_t now_us)
{
    assert(deadline_us > now_us);
    return (uint32_t) ((deadline_us - now_us + 999) / 1000);
}

/* A coarse timer may run early. Arm a new one-shot for the remaining
 * interval against the original cached deadline. */
static void firstPayloadExpired(void *userdata)
{
    first_payload_window_t *window = userdata;
    const uint64_t          now    = wloopNowLoopRunTime(getWorkerLoop(lineGetWID(window->line)));
    if (now < window->deadline_us)
    {
        if (! tunnelTimerArm(window->tunnel,
                             window->line,
                             &window->wake,
                             firstPayloadRemainingMs(window->deadline_us, now),
                             false,
                             kTunnelWakeOrdinary,
                             firstPayloadExpired,
                             window))
            window->notify(window->owner, kFirstPayloadWindowRearmFailed);
        return;
    }
    window->due = true;
    window->notify(window->owner, kFirstPayloadWindowDue);
}

void firstPayloadWindowStart(first_payload_window_t *window, wloop_t *loop, uint32_t timeout_ms)
{
    assert(window != NULL && loop != NULL && ! window->started);
    assert(currentThreadOwnsWorker(getLoopWorkerWID(loop)));
    window->started     = true;
    window->deadline_us = wloopNowLoopRunTime(loop) + (uint64_t) timeout_ms * 1000;
}

first_payload_window_arm_result_t firstPayloadWindowArm(first_payload_window_t *window, tunnel_t *t, line_t *line,
                                                        FirstPayloadWindowNotifyFn notify, void *owner)
{
    wloop_t *loop = getWorkerLoop(lineGetWID(line));
    assert(window != NULL && notify != NULL);
    assert(window->started && ! tunnelWakePending(&window->wake) && ! window->due);
    assert(currentThreadOwnsWorker(getLoopWorkerWID(loop)));
    uint64_t now = wloopNowLoopRunTime(loop);
    if (now >= window->deadline_us)
    {
        /* Elapsed deadlines skip wtimerAdd but require the same admission. */
        if (wloopIsQuiescing(loop))
            return kFirstPayloadWindowArmFailed;
        window->due = true;
        return kFirstPayloadWindowArmDue;
    }
    if (! tunnelTimerArm(t,
                         line,
                         &window->wake,
                         firstPayloadRemainingMs(window->deadline_us, now),
                         false,
                         kTunnelWakeOrdinary,
                         firstPayloadExpired,
                         window))
        return kFirstPayloadWindowArmFailed;
    window->tunnel = t;
    window->line   = line;
    window->notify = notify;
    window->owner  = owner;
    return kFirstPayloadWindowArmed;
}

void firstPayloadWindowCancel(first_payload_window_t *window)
{
    tunnelWakeCancel(&window->wake);
    window->due = false;
}
