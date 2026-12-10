#include "runtime.h"

#include "loggers/network_logger.h"

static void quicCancelTimer(quic_context_t *context)
{
    if (context->timer != NULL)
    {
        wtimer_t *timer = context->timer;
        context->timer  = NULL;
        weventSetUserData(timer, NULL);
        wtimerDelete(timer);
    }
}

void quicCancelWakeups(quic_context_t *context)
{
    if (wloopDeferPending(&context->pump_deferred))
        discard wloopDeferCancel(getWorkerLoop(context->wid), &context->pump_deferred);
    quicCancelTimer(context);
}

static void quicWake(void *userdata)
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
        quicWake(context);
    }
}

void quicArm(quic_context_t *context, bool more_work)
{
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (atomicLoadRelaxed(&state->stopping))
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
    uint64_t deadline = ww_quic_engine_deadline(context->engine);
    if (context->final_flush && context->final_deadline_us < deadline)
    {
        deadline = context->final_deadline_us;
    }
    if (deadline == UINT64_MAX)
    {
        quicCancelTimer(context);
        return;
    }
    uint64_t wait = deadline <= now ? 1 : (deadline - now + 999) / 1000;
    if (wait > UINT32_MAX)
    {
        wait = UINT32_MAX;
    }
    /* wtimerAdd rounds multiples of 100ms down to its coarse grid. Avoid those
     * values so the QUIC deadline is always rounded upward. */
    if (wait >= 1000 && wait % 100 == 0)
    {
        ++wait;
    }
    wloopUpdateTime(loop);
    if (context->timer != NULL)
    {
        if (! wtimerReset(context->timer, (uint32_t) wait))
        {
            quicFail(context, "owner timer rearm refused");
        }
        return;
    }
    context->timer = wtimerAdd(loop, quicTimer, (uint32_t) wait, INFINITE);
    if (context->timer == NULL)
    {
        quicFail(context, "owner timer admission refused");
        return;
    }
    weventSetUserData(context->timer, context);
}
