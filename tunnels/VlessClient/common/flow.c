#include "internal.h"

bool vlessclientAssociationAlive(tunnel_t *t, line_t *next_line, line_t *prev_line)
{
    if (! lineIsAlive(next_line))
        return false;
    /* Closing either UDP side synchronously destroys the owned carrier. */
    if (next_line != prev_line)
        return true;
    /* A nested TCP exchange can bypass us after clearing the live line's slot. */
    const vlessclient_lstate_t *ls = lineGetState(next_line, t);
    return ls->phase != kVlessClientPhaseClosed;
}

void vlessclientTryBypass(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    if (ls->kind != kVlessClientLineKindDirect || ! ls->request_sent || ! ls->response_complete || ls->receiving)
        return;
    assert(bufferreaderLength(&ls->reader) == 0 && bufferreaderHeaderLength(&ls->reader) == 0 &&
           bufferreaderEntryCount(&ls->reader) == 0);
    vlessclientLinestateDestroy(ls);
    tunnelBypassLine(t, l);
}

void vlessclientSendDueRequest(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed || ls->request_sent || ! firstPayloadWindowIsDue(&ls->first_payload) ||
        ls->carrier_paused || ! wloopNormalDispatchAllowed(getWorkerLoop(lineGetWID(l))))
        return;
    /* Encoding consumes no caller input and performs its sole callback last. */
    if (UNLIKELY(! vlessclientSendInitialRequest(t, l, ls, NULL)))
        vlessclientCloseLine(t, l, kVlessClientCloseInternal);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    vlessclient_lstate_t *ls = owner;
    if (event == kFirstPayloadWindowDue)
        vlessclientSendDueRequest(ls->tunnel, ls->line);
    else
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        vlessclientCloseLine(ls->tunnel, ls->line, kVlessClientCloseInternal);
    }
}

void vlessclientStartNext(tunnel_t *t, line_t *l, line_t *application)
{
    lineRef(l);
    if (application != l)
        lineRef(application);
    tunnelNextUpStreamInit(t, l);
    if (vlessclientAssociationAlive(t, l, application))
    {
        vlessclient_lstate_t *ls   = lineGetState(l, t);
        wloop_t              *loop = getWorkerLoop(lineGetWID(l));
        if (! ls->request_sent && wloopNormalDispatchAllowed(loop))
        {
            vlessclient_tstate_t *ts = tunnelGetState(t);
            firstPayloadWindowStart(&ls->first_payload, loop, ts->first_payload_timeout_ms);
            switch (firstPayloadWindowArm(&ls->first_payload, loop, firstPayloadWindowNotified, ls))
            {
            case kFirstPayloadWindowArmDue:
                vlessclientSendDueRequest(t, l);
                break;
            case kFirstPayloadWindowArmFailed:
                vlessclientCloseLine(t, l, kVlessClientCloseInternal);
                break;
            case kFirstPayloadWindowArmed:
                break;
            }
        }
    }
    if (application != l)
        lineUnref(application);
    lineUnref(l);
}

void vlessclientOnNextEstablished(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    assert(ls->phase != kVlessClientPhaseClosed);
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
    if (ls->phase == kVlessClientPhaseClosed || ls->kind == kVlessClientLineKindUdpApplication)
        return;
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
    lineRef(l);
    lineRef(application);
    tunnelPrevDownStreamResume(t, application);
    if (lineIsAlive(l))
        vlessclientSendDueRequest(t, l);
    lineUnref(application);
    lineUnref(l);
}
