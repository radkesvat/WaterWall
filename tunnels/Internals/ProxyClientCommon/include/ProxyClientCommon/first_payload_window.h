#pragma once

#include "wwapi.h"

typedef enum first_payload_window_arm_result_e
{
    kFirstPayloadWindowArmDue,
    kFirstPayloadWindowArmed,
    kFirstPayloadWindowArmFailed
} first_payload_window_arm_result_t;

typedef enum first_payload_window_event_e
{
    kFirstPayloadWindowDue,
    kFirstPayloadWindowRearmFailed
} first_payload_window_event_t;

/* Both notifications run in the sending slot's protected frame. The
 * one-shot has detached and the callback can retire its owner. */
typedef void (*FirstPayloadWindowNotifyFn)(void *owner, first_payload_window_event_t event);

/* Embedded at a stable address in the client's line state. Zero is idle; all
 * operations belong to the exact direct line/carrier's event worker. The helper
 * owns only its timer, never a line or line reference. Fields are private. */
typedef struct first_payload_window_s
{
    tunnel_wake_t              wake;
    tunnel_t                  *tunnel;
    line_t                    *line;
    uint64_t                   deadline_us;
    FirstPayloadWindowNotifyFn notify;
    void                      *owner;
    bool                       started : 1;
    bool                       due : 1;
} first_payload_window_t;

/* Call once on a zeroed window after submitting next Init, if the line and
 * association are still active and the request is unsent. A queued Init
 * need not have run. Record the cached owner-loop deadline without calling out. */
void firstPayloadWindowStart(first_payload_window_t *window, wloop_t *loop, uint32_t timeout_ms);

/* Call once after Start on the same loop. Arm never invokes notify inline.
 * Effective quiescence refuses even an elapsed deadline. ArmDue latches due,
 * ArmFailed leaves no timer, and Armed retains notify/owner until expiry or
 * cancellation. The node handles initial arm and asynchronous rearm refusal.
 * Notify may receive a nullable owner if the caller needs no context. */
WW_MUST_USE first_payload_window_arm_result_t firstPayloadWindowArm(first_payload_window_t *window, tunnel_t *t,
                                                                    line_t *line, FirstPayloadWindowNotifyFn notify,
                                                                    void *owner);

static inline bool firstPayloadWindowIsDue(const first_payload_window_t *window)
{
    assert(window != NULL);
    return window->due;
}

/* Idempotent, including zero/unstarted state and notification callbacks. Clears
 * the due latch on request commitment. WW cancels outstanding timers when
 * retiring a slot or quiescing its worker. */
void firstPayloadWindowCancel(first_payload_window_t *window);
