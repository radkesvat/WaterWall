/*
 * Covers: fallback finish lifetime fixture; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and cleanup;
 * this header has no independent CTest entry.
 * Cases: the explicit main/fixture operations and boundary vectors below
 * Checks: test payload exceeded the pooled buffer; the preceding test retained a delayed task; more than
 * one delayed fallback task was scheduled; the test expected a delayed fallback task
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network or
 * application-throughput behavior.
 * CTest: owning suite registration in tests/cmake/native/; this is a helper/conditional source, not a
 * separate selectable test
 */
#pragma once

/*
 * Deterministic fallback-branch fixture shared by the three Layer-4 server
 * lifecycle tests.  It models the delayed line-task reference without letting
 * wall-clock time or a real event loop decide when the branch is driven.
 */

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "splice_buffer.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wloop_internal.h"

typedef struct fallback_finish_fixture_s fallback_finish_fixture_t;
typedef void (*fallback_finish_inject_fn)(fallback_finish_fixture_t *fixture, line_t *line);

enum
{
    kFallbackFinishCaptureSpan = 32
};

struct fallback_finish_fixture_s
{
    tunnel_t                     *node;
    tunnel_t                     *fallback;
    fallback_finish_inject_fn     inject_during_init;
    fallback_finish_inject_fn     inject_on_held_init;
    fallback_finish_inject_fn     inject_during_payload;
    uint8_t                       received[256];
    uint32_t                      received_len;
    uint64_t                      received_total_len;
    uint8_t                       received_prefix[kFallbackFinishCaptureSpan];
    uint32_t                      received_prefix_len;
    uint8_t                       received_suffix[kFallbackFinishCaptureSpan];
    uint32_t                      received_suffix_len;
    uint32_t                      init_calls;
    bool                          held_at_init;
    uint32_t                      payload_calls;
    uint32_t                      finish_calls;
};

typedef struct fallback_finish_scheduled_task_s
{
    line_t          *line;
    tunnel_t        *tunnel;
    LineTaskFnNoBuf  callback;
    LineTaskCancelFn on_cancel;
    uint32_t         delay_ms;
    bool             pending;
    bool             refuse;
} fallback_finish_scheduled_task_t;

static fallback_finish_scheduled_task_t g_fallback_finish_task;

/* A classified transcript belongs to the receiving slot. Match the production
 * authentication turn instead of invoking a helper with an unprotected view. */
static inline void fallbackFixtureTurn(tunnel_t *owner, line_t *line, TunnelDrainFn run, void *arg)
{
    tunnel_drain_t token = {0};
    twfRequire(tunnelRetainDrain(owner, line, &token), "fallback turn registration failed");
    twfRequire(tunnelRunDrain(&token, run, arg), "fallback turn was not admitted");
}

static fallback_finish_fixture_t *fallbackFinishFixture(tunnel_t *t)
{
    return *(fallback_finish_fixture_t **) tunnelGetState(t);
}

static inline void fallbackFinishBranchEst(fallback_finish_fixture_t *fixture, line_t *line)
{
    tunnelPrevDownstreamEst(fixture->fallback, line);
}

static inline void fallbackFinishOwnerClosesOnEst(tunnel_t *owner, line_t *line)
{
    twfPrevEst(owner, line);
    tunnelCloseFrom(owner, line);
}

static void fallbackFinishFallbackInit(tunnel_t *t, line_t *line)
{
    fallback_finish_fixture_t *fixture = fallbackFinishFixture(t);
    ++fixture->init_calls;
    if (fixture->inject_during_init != NULL)
    {
        fixture->inject_during_init(fixture, line);
    }
    if (! tunnelConsumerPaused(t, line, false))
        return;
    fixture->held_at_init = true;
    if (fixture->inject_on_held_init != NULL)
    {
        fixture->inject_on_held_init(fixture, line);
    }
}

static void fallbackFinishCapturePayload(fallback_finish_fixture_t *fixture, const sbuf_t *buf)
{
    const uint8_t *data           = sbufGetRawPtr(buf);
    const uint32_t len            = sbufGetLength(buf);
    const uint32_t received_space = (uint32_t) sizeof(fixture->received) - fixture->received_len;
    const uint32_t received_copy  = min(received_space, len);
    const uint32_t prefix_space   = kFallbackFinishCaptureSpan - fixture->received_prefix_len;
    const uint32_t prefix_copy    = min(prefix_space, len);

    if (received_copy > 0)
    {
        memoryCopy(fixture->received + fixture->received_len, data, received_copy);
        fixture->received_len += received_copy;
    }
    if (prefix_copy > 0)
    {
        memoryCopy(fixture->received_prefix + fixture->received_prefix_len, data, prefix_copy);
        fixture->received_prefix_len += prefix_copy;
    }

    if (len >= kFallbackFinishCaptureSpan)
    {
        memoryCopy(fixture->received_suffix, data + len - kFallbackFinishCaptureSpan, kFallbackFinishCaptureSpan);
        fixture->received_suffix_len = kFallbackFinishCaptureSpan;
    }
    else if (fixture->received_suffix_len + len <= kFallbackFinishCaptureSpan)
    {
        memoryCopy(fixture->received_suffix + fixture->received_suffix_len, data, len);
        fixture->received_suffix_len += len;
    }
    else
    {
        const uint32_t keep = kFallbackFinishCaptureSpan - len;
        memoryMove(fixture->received_suffix, fixture->received_suffix + fixture->received_suffix_len - keep, keep);
        memoryCopy(fixture->received_suffix + keep, data, len);
        fixture->received_suffix_len = kFallbackFinishCaptureSpan;
    }

    fixture->received_total_len += len;
}

static input_result_t fallbackFinishFallbackPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t                    *buf     = sbufEnsureOrdinary(lineGetBufferPool(line), inputTake(input));
    fallback_finish_fixture_t *fixture = fallbackFinishFixture(t);

    fallbackFinishCapturePayload(fixture, buf);
    ++fixture->payload_calls;
    lineReuseBuffer(line, buf);

    if (fixture->inject_during_payload != NULL)
    {
        fixture->inject_during_payload(fixture, line);
    }
    return kInputReady;
}

static void fallbackFinishFallbackFinish(tunnel_t *t, line_t *line)
{
    fallback_finish_fixture_t *fixture = fallbackFinishFixture(t);

    ++fixture->finish_calls;
    discard line;
}

static tunnel_t *fallbackFinishCreateBranch(fallback_finish_fixture_t *fixture)
{
    tunnel_t *fallback = tunnelCreate(NULL, sizeof(fallback_finish_fixture_t *), 0);
    twfRequire(fallback != NULL, "failed to create the fallback test branch");

    *(fallback_finish_fixture_t **) tunnelGetState(fallback) = fixture;
    fallback->fnInitU                                        = fallbackFinishFallbackInit;
    fallback->fnPayloadU                                     = fallbackFinishFallbackPayload;
    fallback->fnFinishU                                      = fallbackFinishFallbackFinish;
    fixture->fallback                                        = fallback;
    return fallback;
}

static sbuf_t *fallbackFinishMakePayload(buffer_pool_t *pool, const char *text)
{
    const uint32_t len = (uint32_t) stringLength(text);
    sbuf_t        *buf = bufferpoolGetLargeBuffer(pool);

    twfRequire(sbufGetWritableCapacity(buf) >= len, "test payload exceeded the pooled buffer");
    sbufSetLength(buf, len);
    sbufWrite(buf, text, len);
    return buf;
}

static void fallbackFinishResetScheduledTask(void)
{
    twfRequire(! g_fallback_finish_task.pending, "the preceding test retained a delayed task");
    memoryZero(&g_fallback_finish_task, sizeof(g_fallback_finish_task));
}

line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf callback,
                                                         uint32_t delay_ms, tunnel_t *t, LineTaskCancelFn on_cancel);

line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf callback,
                                                         uint32_t delay_ms, tunnel_t *t, LineTaskCancelFn on_cancel)
{
    twfRequire(! g_fallback_finish_task.pending, "more than one delayed fallback task was scheduled");

    if (g_fallback_finish_task.refuse)
    {
        lineRef(line);
        if (on_cancel != NULL)
        {
            on_cancel(t, line, kLineTaskCancelAdmissionClosed);
        }
        lineUnref(line);
        return kLineTaskSubmitRejectedSettled;
    }

    lineRef(line);
    g_fallback_finish_task = (fallback_finish_scheduled_task_t) {
        .line      = line,
        .tunnel    = t,
        .callback  = callback,
        .on_cancel = on_cancel,
        .delay_ms  = delay_ms,
        .pending   = true,
        .refuse    = false,
    };
    return delay_ms == 0 ? kLineTaskSubmitAcceptedAsync : kLineTaskSubmitTimerArmed;
}

static void fallbackFinishDriveDelayedTask(void)
{
    twfRequire(g_fallback_finish_task.pending, "the test expected a delayed fallback task");

    const fallback_finish_scheduled_task_t task = g_fallback_finish_task;
    memoryZero(&g_fallback_finish_task, sizeof(g_fallback_finish_task));

    wloop_t *loop = getWorkerLoop(lineGetWID(task.line));
    wloopEnterOperation();
    if (tunnelDispatchAdmitCallback(task.line, task.tunnel))
    {
        task.callback(task.tunnel, task.line);
    }
    else if (task.on_cancel != NULL)
    {
        task.on_cancel(task.tunnel,
                       task.line,
                       ! lineIsAlive(task.line) ? kLineTaskCancelLineDead
                       : task.line->aborting    ? kLineTaskCancelLineAborting
                                                : kLineTaskCancelTunnelRetired);
    }
    lineUnref(task.line);
    wloopLeaveOperation(loop);
}
