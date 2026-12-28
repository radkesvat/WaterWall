#include "runtime.h"

void quicCancelProgress(quic_context_t *context)
{
    sessionCancelMember(context->tunnel, context->application_line);
    sessionCancelMember(context->tunnel, context->carrier_line);
    context->release_pressure = context->resume_carrier = false;
    context->output_ready                               = NULL;
}

void quicCancelWakeups(quic_context_t *context)
{
    quicCancelProgress(context);
    if (wloopDeferPending(&context->pump_deferred))
        discard wloopDeferCancel(getWorkerLoop(context->wid), &context->pump_deferred);
    wtimerDeleteAndClear(&context->timer);
}

void quicWake(void *userdata)
{
    quic_context_t *context = userdata;
    if (! quicEnter(context))
        return;
    quicPump(context);
    quicLeave(context);
}

static void quicTimer(wtimer_t *timer)
{
    quic_context_t *context = weventGetUserdata(timer);
    if (context != NULL)
    {
        assert(getLoopWorkerWID(weventGetLoop(timer)) == context->wid);
        assert(context->timer == timer);
        /* Dispatch reclaims this one-shot. The pump may rearm or retire the session. */
        context->timer = NULL;
        quicWake(context);
    }
}

void quicScheduleWakeups(quic_context_t *context, bool more_work)
{
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicCancelWakeups(context);
        return;
    }
    wloop_t *loop = getWorkerLoop(context->wid);
    if (more_work && ! wloopDefer(loop, &context->pump_deferred, quicWake, context))
    {
        quicFail(context, "owner pump continuation refused");
        return;
    }
    uint64_t now      = ww_quic_now_us();
    // A deferred carrier can no longer send or retransmit. Only the
    // original delivery deadline can wake a blocked receive drain.
    uint64_t deadline = tunnelFinishIsDeferred(context->tunnel, context->carrier_line)
                            ? context->drain_deadline_us
                            : ww_quic_engine_deadline(context->engine);
    if (context->drain_deadline_us && ! ww_quic_engine_closing(context->engine) &&
        context->drain_deadline_us < deadline)
    {
        deadline = context->drain_deadline_us;
    }
    if (deadline == UINT64_MAX)
    {
        wtimerDeleteAndClear(&context->timer);
        return;
    }
    uint64_t wait = deadline <= now ? 1 : (deadline - now + 999) / 1000;
    if (wait > UINT32_MAX)
    {
        wait = UINT32_MAX;
    }
    if (context->timer != NULL)
    {
        if (! wtimerReset(context->timer, (uint32_t) wait))
        {
            quicFail(context, "owner timer rearm refused");
        }
        return;
    }
    context->timer = wtimerAddDeadline(loop, quicTimer, (uint32_t) wait);
    if (context->timer == NULL)
    {
        quicFail(context, "owner timer admission refused");
        return;
    }
    weventSetUserData(context->timer, context);
}
