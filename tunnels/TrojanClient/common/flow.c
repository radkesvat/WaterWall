#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"
#include "tunnel_dispatch.h"

/* The caller supplies a flow frame or a physical timer-root reference. */
static void sendDueRequest(tunnel_t *t, line_t *l, bool independent)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->request_sent || ! firstPayloadWindowIsDue(&ls->first_payload))
        return;

    const bool direct = ls->kind == kTrojanClientLineKindDirect;
    if (UNLIKELY(! trojanclientSendInitialRequest(t, l, ls, NULL)))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (! direct)
        return;
    // A timer write can admit an upload that yields mid-item. Its last Payload takes over.
    if (independent && (! lineCanStartWork(l, t) || tunnelInputHasItem(t, l, true)))
        return;
    tunnelMakeTransparent(t, l);
}

void trojanclientSendIdleHeader(trojanclient_lstate_t *ls)
{
    line_t                *line = ls->line;
    tunnel_t              *t    = ls->tunnel;
    if (ls->phase == kTrojanClientPhaseClosed || ls->request_sent)
        return;
    if (ls->kind == kTrojanClientLineKindUdpCarrier && ! proxyClientIdleCarrierReady(t, line, ls->application_line))
        return;
    lineRef(line);
    sendDueRequest(t, line, true);
    lineUnref(line);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    trojanclient_lstate_t *ls = owner;
    if (! tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
        return;
    if (event == kFirstPayloadWindowDue)
        trojanclientSendIdleHeader(ls);
    else
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        tunnelCloseFrom(ls->tunnel, ls->line);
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
    tunnelNextUpstreamInit(t, l);
    assert(! ls->request_sent);
    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    firstPayloadWindowStart(&ls->first_payload, loop, ts->first_payload_timeout_ms);
    switch (firstPayloadWindowArm(&ls->first_payload, loop, firstPayloadWindowNotified, ls))
    {
    case kFirstPayloadWindowArmDue:
        sendDueRequest(t, l, false);
        break;
    case kFirstPayloadWindowArmFailed:
        tunnelCloseFrom(t, l);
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
        tunnelPrevDownstreamEst(t, l);
    }
    else if (ls->phase != kTrojanClientPhaseEstablished)
    {
        ls->phase = kTrojanClientPhaseEstablished;
        tunnelPrevDownstreamEst(t, ls->application_line);
    }
}
