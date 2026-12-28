#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"
#include "tunnel_dispatch.h"

void vlessclientTryCompleteTcp(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    if (ls->kind != kVlessClientLineKindDirect || ! ls->request_sent || ! ls->response_complete)
        return;
    assert(bufferreaderLength(&ls->reader) == 0 && bufferreaderHeaderLength(&ls->reader) == 0 &&
           bufferreaderEntryCount(&ls->reader) == 0);
    tunnelMakeTransparent(t, l);
}

/* The caller supplies a flow frame or a physical timer-root reference. */
static void sendDueRequest(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->request_sent || ! firstPayloadWindowIsDue(&ls->first_payload))
        return;

    const bool complete = ls->kind == kVlessClientLineKindDirect && ls->response_complete;
    if (UNLIKELY(! vlessclientSendInitialRequest(t, l, ls, NULL)))
        tunnelCloseFrom(t, l);
    else if (complete && lineCanStartWork(l, t))
        vlessclientTryCompleteTcp(t, l, ls);
}

void vlessclientSendIdleHeader(vlessclient_lstate_t *ls)
{
    line_t               *line = ls->line;
    tunnel_t             *t    = ls->tunnel;
    if (ls->phase == kVlessClientPhaseClosed || ls->request_sent)
        return;
    if (ls->kind == kVlessClientLineKindUdpCarrier && ! proxyClientIdleCarrierReady(t, line, ls->application_line))
        return;
    lineRef(line);
    sendDueRequest(t, line);
    lineUnref(line);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    vlessclient_lstate_t *ls = owner;
    if (! tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
        return;
    if (event == kFirstPayloadWindowDue)
        vlessclientSendIdleHeader(ls);
    else
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        tunnelCloseFrom(ls->tunnel, ls->line);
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
    tunnelNextUpstreamInit(t, l);
    assert(! ls->request_sent);
    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    firstPayloadWindowStart(&ls->first_payload, loop, ts->first_payload_timeout_ms);
    switch (firstPayloadWindowArm(&ls->first_payload, loop, firstPayloadWindowNotified, ls))
    {
    case kFirstPayloadWindowArmDue:
        sendDueRequest(t, l);
        break;
    case kFirstPayloadWindowArmFailed:
        tunnelCloseFrom(t, l);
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
        tunnelPrevDownstreamEst(t, l);
    }
    else if (ls->phase != kVlessClientPhaseEstablished)
    {
        ls->phase = kVlessClientPhaseEstablished;
        tunnelPrevDownstreamEst(t, ls->application_line);
    }
}
