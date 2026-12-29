#pragma once

#include "line_types.h"

/* Enter an independent normal-line callback on its owner worker. Ran
 * says nothing about survival. Busy requires an owned continuation.
 * No argument or callback is retained on any result. */
typedef enum
{
    kTunnelCallbackDenied,
    kTunnelCallbackBusy,
    kTunnelCallbackRan
} tunnel_callback_result_t;

typedef void (*TunnelCallbackFn)(void *userdata);

WW_MUST_USE tunnel_callback_result_t tunnelRunCallback(tunnel_t *owner, line_t *line, TunnelCallbackFn run,
                                                       void *userdata);
/* For a known independent source. Entering mid-traversal is fatal. */
bool tunnelRunRoot(tunnel_t *owner, line_t *line, TunnelCallbackFn run, void *userdata);

/* A stable, zero-initialized registration in the owning slot. One
 * timer or deferral at a time. Cancel before independently releasing
 * its storage. Retirement and worker quiescence cancel automatically. */
typedef enum
{
    kTunnelWakeOrdinary,
    kTunnelWakeDrain
} tunnel_wake_mode_t;

typedef struct tunnel_wake_s
{
    struct list_node   slot_node, worker_node;
    tunnel_t          *owner;
    line_t            *line;
    TunnelCallbackFn   run;
    void              *userdata;
    wtimer_t          *timer;
    wloop_deferred_t   deferred;
    tunnel_wake_mode_t mode;
    bool               periodic;
} tunnel_wake_t;

static inline bool tunnelWakePending(const tunnel_wake_t *wake)
{
    return wake->line != NULL;
}

static inline bool tunnelWakeIsTimer(const tunnel_wake_t *wake)
{
    return wake->timer != NULL;
}

/* Arm uses the coalescing loop clock. Deadline guarantees the full delay.
 * A one-shot or deferral is idle again before callback entry. */
WW_MUST_USE bool tunnelTimerArm(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, uint32_t delay_ms, bool periodic,
                                tunnel_wake_mode_t mode, TunnelCallbackFn run, void *userdata);
WW_MUST_USE bool tunnelTimerArmDeadline(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, uint32_t delay_ms,
                                        tunnel_wake_mode_t mode, TunnelCallbackFn run, void *userdata);
WW_MUST_USE bool tunnelTimerReset(tunnel_wake_t *wake, uint32_t delay_ms);
bool tunnelDefer(tunnel_t *owner, line_t *line, tunnel_wake_t *wake, tunnel_wake_mode_t mode, TunnelCallbackFn run,
                 void *userdata);
WW_MUST_USE bool tunnelWakeAllowDrain(tunnel_wake_t *wake);
void             tunnelWakeCancel(tunnel_wake_t *wake);
