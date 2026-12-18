#include "internal.h"

void vlessclientTryCompleteTcp(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    if (ls->kind != kVlessClientLineKindDirect || ! ls->request_sent || ! ls->response_complete)
        return;
    assert(bufferreaderLength(&ls->reader) == 0 && bufferreaderHeaderLength(&ls->reader) == 0 &&
           bufferreaderEntryCount(&ls->reader) == 0);
    tunnelMakeTransparent(t, l, vlessclientCleanup);
}

/* The caller supplies a flow frame or a physical timer-root reference. */
static void sendDueRequest(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->request_sent || ! firstPayloadWindowIsDue(&ls->first_payload) || ls->carrier_paused)
        return;

    const bool complete = ls->kind == kVlessClientLineKindDirect && ls->response_complete;
    if (UNLIKELY(! vlessclientSendInitialRequest(t, l, ls, NULL)))
        vlessclientCloseLine(t, l, kVlessClientCloseInternal);
    else if (complete && lineCanStartWork(l, t))
        vlessclientTryCompleteTcp(t, l, ls);
}

static void sendIdleHeader(void *owner)
{
    vlessclient_lstate_t *ls   = owner;
    line_t               *line = ls->line;
    tunnel_t             *t    = ls->tunnel;
    if (! lineCanStartWork(line, t) || ls->request_sent || ls->carrier_paused)
        return;
    if (ls->kind == kVlessClientLineKindUdpCarrier && ! tunnelDispatchCanStartBatch(line))
    {
        discard wloopDefer(getCurrentWorkerLoop(), &ls->due_wake, sendIdleHeader, ls);
        return;
    }
    lineRef(line);
    sendDueRequest(t, line);
    lineUnref(line);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    vlessclient_lstate_t *ls = owner;
    if (event == kFirstPayloadWindowDue)
        sendIdleHeader(ls);
    else
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        if (lineCanStartWork(ls->line, ls->tunnel))
            vlessclientCloseLine(ls->tunnel, ls->line, kVlessClientCloseInternal);
    }
}

void vlessclientStartNext(tunnel_t *t, line_t *l, line_t *application)
{
    const vlessclient_tstate_t *ts = tunnelGetState(t);
    vlessclient_lstate_t       *ls = lineGetState(l, t);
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
        sendDueRequest(t, l);
        break;
    case kFirstPayloadWindowArmFailed:
        vlessclientCloseLine(t, l, kVlessClientCloseInternal);
        break;
    case kFirstPayloadWindowArmed:
        break;
    }
}

void vlessclientOnNextEstablished(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    if (ls->phase == kVlessClientPhaseClosed)
        return;
    assert(ls->kind != kVlessClientLineKindUdpApplication);
    if (ls->kind == kVlessClientLineKindDirect)
    {
        ls->phase = kVlessClientPhaseEstablished;
        tunnelPrevDownStreamEst(t, l);
    }
    else if (ls->phase != kVlessClientPhaseEstablished)
    {
        ls->phase = kVlessClientPhaseEstablished;
        tunnelPrevDownStreamEst(t, ls->application_line);
    }
}

void vlessclientSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed)
        return;
    assert(ls->kind != kVlessClientLineKindUdpApplication);
    if (ls->kind == kVlessClientLineKindDirect)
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
    sendDueRequest(t, l);
}
