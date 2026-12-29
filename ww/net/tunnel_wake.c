#include "tunnel_dispatch_internal.h"

bool tunnelDispatchCanStartRoot(const line_t *line)
{
    const tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    return ! dispatch->active && ! dispatch->driving;
}

static bool admitsWake(worker_t *worker, tunnel_t *owner, line_t *line, tunnel_wake_mode_t mode)
{
    return dispatchAdmitsNormal(worker) && line->creator && dispatchMayRun(line, owner, mode == kTunnelWakeDrain) &&
           tunnelDispatchHasTime(line);
}

bool tunnelDispatchAdmitCallback(line_t *line, tunnel_t *owner)
{
    if (! line->creator)
        return lineCanStartWork(line, owner);
    return admitsWake(dispatchWorker(line), owner, line, kTunnelWakeOrdinary);
}

static bool runRoot(tunnel_t *owner, line_t *line, tunnel_wake_mode_t mode, TunnelCallbackFn run, void *userdata)
{
    worker_t *worker = dispatchWorker(line);
    wloopEnterOperation();
    const bool admitted = admitsWake(worker, owner, line, mode);
    if (admitted)
        dispatchRunCallback(line, owner, run, userdata);
    wloopLeaveOperation(worker->loop);
    return admitted;
}

bool tunnelRunRoot(tunnel_t *owner, line_t *line, TunnelCallbackFn run, void *userdata)
{
    return runRoot(owner, line, kTunnelWakeOrdinary, run, userdata);
}

tunnel_callback_result_t tunnelRunCallback(tunnel_t *owner, line_t *line, TunnelCallbackFn run, void *userdata)
{
    if (! tunnelDispatchCanStartRoot(line))
        return kTunnelCallbackBusy;
    return tunnelRunRoot(owner, line, run, userdata) ? kTunnelCallbackRan : kTunnelCallbackDenied;
}

static void unlinkWake(tunnel_wake_t *wake)
{
    list_del(&wake->slot_node);
    list_del(&wake->worker_node);
    *wake = (tunnel_wake_t) {0};
}

void tunnelWakeCancel(tunnel_wake_t *wake)
{
    if (! tunnelWakePending(wake))
        return;
    worker_t *worker = dispatchWorker(wake->line);
    if (wake->timer)
        wtimerDeleteAndClear(&wake->timer);
    else
        discard wloopDeferCancel(worker->loop, &wake->deferred);
    unlinkWake(wake);
}

void dispatchCancelWakes(line_dispatch_slot_t *slot, progress_revocation_t mode)
{
    if (! queueHasEntries(&slot->wakes))
        return;
    struct list_node *node, *next;
    list_for_each_safe(node, next, &slot->wakes)
    {
        tunnel_wake_t *wake = list_entry(node, tunnel_wake_t, slot_node);
        if (mode == kRevokeAll || (mode == kRevokeDrains && wake->mode == kTunnelWakeDrain) ||
            (mode == kRevokeOrdinary && wake->mode == kTunnelWakeOrdinary))
            tunnelWakeCancel(wake);
    }
}

/* Timer and local deferral delivery are already independent loop roots.
 * An executing one-shot belongs to the event loop. The callback may reuse
 * this handle immediately or retire its entire containing slot. */
static void runWake(void *userdata)
{
    tunnel_wake_t           *wake     = userdata;
    line_t                  *line     = wake->line;
    worker_t                *worker   = dispatchWorker(line);
    tunnel_t                *owner    = wake->owner;
    TunnelCallbackFn         run      = wake->run;
    void                    *arg      = wake->userdata;
    const tunnel_wake_mode_t mode     = wake->mode;
    const bool               periodic = wake->periodic;
    if (! periodic)
        unlinkWake(wake);
    if (admitsWake(worker, owner, line, mode))
        dispatchRunCallback(line, owner, run, arg);
    else if (periodic)
        tunnelWakeCancel(wake);
}

static void fireTimer(wtimer_t *timer)
{
    tunnel_wake_t *wake = weventGetUserdata(timer);
    assert(wake->timer == timer);
    if (! wake->periodic)
        weventSetUserData(timer, NULL);
    runWake(wake);
}

/* The participant keeps the line alive. Disarm both sources before
 * retiring their participant or quiescing its worker. */
static void publishWake(worker_t *worker, tunnel_t *owner, line_t *line, tunnel_wake_t *wake, tunnel_wake_mode_t mode,
                        TunnelCallbackFn run, void *userdata)
{
    assert(run && (mode == kTunnelWakeOrdinary || mode == kTunnelWakeDrain));
    wake->owner    = owner;
    wake->line     = line;
    wake->run      = run;
    wake->userdata = userdata;
    wake->mode     = mode;
    list_add_tail(&wake->slot_node, queueHead(&bindDispatchSlot(line, owner)->wakes));
    list_add_tail(&wake->worker_node, queueHead(&worker->dispatch.wakes));
}

static bool armTimer(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, uint32_t delay_ms, bool deadline,
                     bool periodic, tunnel_wake_mode_t mode, TunnelCallbackFn run, void *userdata)
{
    worker_t *worker = dispatchWorker(line);
    if (tunnelWakePending(wake) || ! admitsWake(worker, owner, line, mode))
        return false;
    wake->timer = deadline ? wtimerAddDeadline(worker->loop, fireTimer, delay_ms)
                           : wtimerAdd(worker->loop, fireTimer, delay_ms, periodic ? INFINITE : 1);
    if (! wake->timer)
        return false;
    wake->periodic = periodic;
    weventSetUserData(wake->timer, wake);
    publishWake(worker, owner, line, wake, mode, run, userdata);
    return true;
}

bool tunnelTimerArm(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, uint32_t delay_ms, bool periodic,
                    tunnel_wake_mode_t mode, TunnelCallbackFn run, void *userdata)
{
    return armTimer(owner, line, wake, delay_ms, false, periodic, mode, run, userdata);
}

bool tunnelTimerArmDeadline(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, uint32_t delay_ms,
                            tunnel_wake_mode_t mode, TunnelCallbackFn run, void *userdata)
{
    return armTimer(owner, line, wake, delay_ms, true, false, mode, run, userdata);
}

bool tunnelTimerReset(tunnel_wake_t *wake, uint32_t delay_ms)
{
    return wake->timer && admitsWake(dispatchWorker(wake->line), wake->owner, wake->line, wake->mode) &&
           wtimerReset(wake->timer, delay_ms);
}

bool tunnelDefer(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, tunnel_wake_mode_t mode, TunnelCallbackFn run,
                 void *userdata)
{
    worker_t *worker = dispatchWorker(line);
    if (tunnelWakePending(wake) || ! admitsWake(worker, owner, line, mode) ||
        ! wloopDefer(worker->loop, &wake->deferred, runWake, wake))
        return false;
    publishWake(worker, owner, line, wake, mode, run, userdata);
    return true;
}

bool tunnelWakeAllowDrain(tunnel_wake_t *wake)
{
    if (! tunnelWakePending(wake) ||
        ! admitsWake(dispatchWorker(wake->line), wake->owner, wake->line, kTunnelWakeDrain))
        return false;
    wake->mode = kTunnelWakeDrain;
    return true;
}

/* A retained drain is an external source's one-shot permission. The
 * same slot that owns a managed timer keeps the line alive until it
 * unlinks this token. The external source owns its own storage. */
bool tunnelRetainDrain(tunnel_t *self, line_t *line, tunnel_drain_t *token)
{
    worker_t *worker = dispatchWorker(line);
    assert(self && ! line->is_packet_line);
    if (! admitsWake(worker, self, line, kTunnelWakeDrain))
        return false;
    if (token->line)
        return token->line == line && token->owner == self;
    token->owner = self;
    token->line  = line;
    list_add_tail(&token->node, queueHead(&bindDispatchSlot(line, self)->drains));
    return true;
}

void tunnelCancelDrain(tunnel_drain_t *token)
{
    if (! token->line)
        return;
    discard dispatchWorker(token->line);
    list_del(&token->node);
    *token = (tunnel_drain_t) {0};
}

bool tunnelRunDrain(tunnel_drain_t *token, TunnelDrainFn run, void *userdata)
{
    line_t *line = token->line;
    if (! line)
        return false;
    tunnel_t *owner = token->owner;
    tunnelCancelDrain(token);
    return runRoot(owner, line, kTunnelWakeDrain, run, userdata);
}
