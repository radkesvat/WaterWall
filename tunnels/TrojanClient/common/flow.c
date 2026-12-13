#include "internal.h"

void trojanclientSendDueRequest(tunnel_t *t, line_t *l)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->request_sent || ! firstPayloadWindowIsDue(&ls->first_payload) || ls->carrier_paused)
        return;
    /* Encoding consumes no caller input and performs its sole callback last. */
    if (UNLIKELY(! trojanclientSendInitialRequest(t, l, ls, NULL)))
        trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    trojanclient_lstate_t *ls = owner;
    if (event == kFirstPayloadWindowDue)
        trojanclientSendDueRequest(ls->tunnel, ls->line);
    else
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        trojanclientCloseLine(ls->tunnel, ls->line, kTrojanClientCloseInternal);
    }
}

void trojanclientStartNext(tunnel_t *t, line_t *l, line_t *application)
{
    const trojanclient_tstate_t *ts = tunnelGetState(t);
    trojanclient_lstate_t       *ls = lineGetState(l, t);
    /* Snapshot the application's target on the sending line before the next
     * transport can replace its destination during Init. */
    proxyClientCopyTarget(&ls->target_addr, lineGetDestinationAddressContext(application), ts->resolve_domains);

    lineRef(l);
    if (application != l)
        lineRef(application);
    tunnelNextUpStreamInit(t, l);
    /* Closing either UDP side destroys the owned carrier. Direct TCP can
     * close or bypass the local state while the borrowed line survives. */
    if (lineIsAlive(l) && ls->phase != kTrojanClientPhaseClosed && ! ls->request_sent)
    {
        wloop_t *loop = getWorkerLoop(lineGetWID(l));
        firstPayloadWindowStart(&ls->first_payload, loop, ts->first_payload_timeout_ms);
        switch (firstPayloadWindowArm(&ls->first_payload, loop, firstPayloadWindowNotified, ls))
        {
        case kFirstPayloadWindowArmDue:
            trojanclientSendDueRequest(t, l);
            break;
        case kFirstPayloadWindowArmFailed:
            trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
            break;
        case kFirstPayloadWindowArmed:
            break;
        }
    }
    if (application != l)
        lineUnref(application);
    lineUnref(l);
}

void trojanclientOnNextEstablished(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls)
{
    assert(ls->phase != kTrojanClientPhaseClosed);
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
    assert(ls->phase != kTrojanClientPhaseClosed);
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
    lineRef(l);
    lineRef(application);
    tunnelPrevDownStreamResume(t, application);
    if (lineIsAlive(l))
        trojanclientSendDueRequest(t, l);
    lineUnref(application);
    lineUnref(l);
}
