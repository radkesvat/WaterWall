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
    tunnelWakeCancel(&context->pump_deferred);
    tunnelWakeCancel(&context->alarm);
}

void quicWake(void *userdata)
{
    quic_context_t *context = userdata;
    if (! quicEnter(context))
        return;
    quicPump(context);
    quicLeave(context);
}

void quicScheduleWakeups(quic_context_t *context, bool more_work)
{
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicCancelWakeups(context);
        return;
    }
    tunnel_t  *owner     = context->tunnel;
    line_t    *carrier   = context->carrier_line;
    const bool finishing = tunnelFinishIsDeferred(owner, carrier);
    if (more_work && ! tunnelDefer(owner, carrier, &context->pump_deferred, kTunnelWakeOrdinary, quicWake, context))
    {
        quicFail(context, "owner pump continuation refused");
        return;
    }
    uint64_t now      = ww_quic_now_us();
    // A deferred carrier can no longer send or retransmit. Only the
    // original delivery deadline can wake a blocked receive drain.
    uint64_t deadline = finishing ? context->drain_deadline_us : ww_quic_engine_deadline(context->engine);
    if (context->drain_deadline_us && ! ww_quic_engine_closing(context->engine) &&
        context->drain_deadline_us < deadline)
    {
        deadline = context->drain_deadline_us;
    }
    if (deadline == UINT64_MAX)
    {
        tunnelWakeCancel(&context->alarm);
        return;
    }
    uint64_t wait = deadline <= now ? 1 : (deadline - now + 999) / 1000;
    if (wait > UINT32_MAX)
    {
        wait = UINT32_MAX;
    }
    if (tunnelWakePending(&context->alarm))
    {
        if (! tunnelTimerReset(&context->alarm, (uint32_t) wait))
            quicFail(context, "owner timer rearm refused");
        return;
    }
    const tunnel_wake_mode_t mode = finishing ? kTunnelWakeDrain : kTunnelWakeOrdinary;
    if (! tunnelTimerArmDeadline(owner, carrier, &context->alarm, (uint32_t) wait, mode, quicWake, context))
        quicFail(context, "owner timer admission refused");
}
