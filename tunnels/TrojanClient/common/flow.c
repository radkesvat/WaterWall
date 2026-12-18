#include "internal.h"

/* The caller supplies a flow frame or a physical timer-root reference. */
static void sendDueRequest(tunnel_t *t, line_t *l, bool independent)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->request_sent || ! firstPayloadWindowIsDue(&ls->first_payload) || ls->carrier_paused)
        return;

    const bool direct = ls->kind == kTrojanClientLineKindDirect;
    if (UNLIKELY(! trojanclientSendInitialRequest(t, l, ls, NULL)))
        trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
    else if (direct && (! independent || lineCanStartWork(l, t)))
        tunnelMakeTransparent(t, l, trojanclientCleanup);
}

static void sendIdleHeader(void *owner)
{
    trojanclient_lstate_t *ls   = owner;
    line_t                *line = ls->line;
    tunnel_t              *t    = ls->tunnel;
    if (! lineCanStartWork(line, t) || ls->request_sent || ls->carrier_paused)
        return;
    if (ls->kind == kTrojanClientLineKindUdpCarrier && ! tunnelDispatchCanStartBatch(line))
    {
        discard wloopDefer(getCurrentWorkerLoop(), &ls->due_wake, sendIdleHeader, ls);
        return;
    }
    lineRef(line);
    sendDueRequest(t, line, true);
    lineUnref(line);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    trojanclient_lstate_t *ls = owner;
    if (event == kFirstPayloadWindowDue)
        sendIdleHeader(ls);
    else
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        if (lineCanStartWork(ls->line, ls->tunnel))
            trojanclientCloseLine(ls->tunnel, ls->line, kTrojanClientCloseInternal);
    }
}

void trojanclientStartNext(tunnel_t *t, line_t *l, line_t *application)
{
    const trojanclient_tstate_t *ts = tunnelGetState(t);
    trojanclient_lstate_t       *ls = lineGetState(l, t);
    /* The next transport may replace its destination during Init. */
    proxyClientCopyTarget(&ls->target_addr, lineGetDestinationAddressContext(application), ts->resolve_domains);

    /* Direct Init runs in this slot's frame. A fresh UDP carrier queues
     * its Init until the application frame returns. In either case the
     * first request cannot arrive before the deadline is armed. */
    tunnelNextUpStreamInit(t, l);
    assert(! ls->request_sent);
    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    firstPayloadWindowStart(&ls->first_payload, loop, ts->first_payload_timeout_ms);
    switch (firstPayloadWindowArm(&ls->first_payload, loop, firstPayloadWindowNotified, ls))
    {
    case kFirstPayloadWindowArmDue:
        sendDueRequest(t, l, false);
        break;
    case kFirstPayloadWindowArmFailed:
        trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
        break;
    case kFirstPayloadWindowArmed:
        break;
    }
}

void trojanclientOnNextEstablished(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls)
{
    if (ls->phase == kTrojanClientPhaseClosed)
        return;
    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
    {
        ls->phase = kTrojanClientPhaseEstablished;
        tunnelPrevDownStreamEst(t, l);
    }
    else if (ls->phase != kTrojanClientPhaseEstablished)
    {
        ls->phase = kTrojanClientPhaseEstablished;
        tunnelPrevDownStreamEst(t, ls->application_line);
    }
}

void trojanclientSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanClientPhaseClosed)
        return;
    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
    {
        if (paused)
            tunnelPrevDownStreamPause(t, l);
        else
            tunnelPrevDownStreamResume(t, l);
        return;
    }
    if (ls->carrier_paused == paused)
        return;
    line_t *application = ls->application_line;
    ls->carrier_paused  = paused;
    if (paused)
    {
        tunnelPrevDownStreamPause(t, application);
        return;
    }
    tunnelPrevDownStreamResume(t, application);
    sendDueRequest(t, l, false);
}
