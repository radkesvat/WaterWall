#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"

/* A coalesced wire delivery can be larger than the application's entire
 * queue. Only the carrier's borrowed cursor holds its unread suffix. */
static input_result_t drainUdp(tunnel_t *t, line_t *l, line_t *application, stream_input_t *stream, bool finishing)
{
    const size_t initial   = streamAvailable(stream);
    unsigned remaining = kVlessUdpBurst;
    uint16_t     length;
    while (vlessPeekUdpPacket(stream, &length))
    {
        const bool spent = initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes || ! remaining;
        if (proxyClientYieldUdp(t, l, application, kVlessUdpBurst, spent, finishing))
            return kInputBlocked;
        sbuf_t *body = vlessTakeUdpPacket(l, stream, length);
        if (! body)
            break;
        --remaining;
        tunnelPrevDownstreamPayload(t, application, body);
        if (application->aborting)
            break;
    }
    return kInputReady;
}

input_result_t vlessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed ||
        (ls->kind == kVlessClientLineKindUdpCarrier && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    assert(ls->kind != kVlessClientLineKindUdpApplication);
    if (ls->kind == kVlessClientLineKindDirect && ls->response_complete)
    {
        inputForward(input);
        return kInputReady;
    }
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (! ls->response_complete)
    {
        const vless_header_result_t result = vlessclientReadResponse(ls, stream);
        if (result == kVlessHeaderInvalid)
            tunnelCloseFrom(t, l);
        if (result != kVlessHeaderReady)
            return kInputReady;
    }
    if (ls->kind == kVlessClientLineKindDirect)
    {
        while (inputHasItem(input))
            inputForward(input);
        vlessclientTryCompleteTcp(t, l, ls);
        return kInputReady;
    }
    return drainUdp(t, l, ls->application_line, stream, false);
}

static void finishUdp(tunnel_t *t, line_t *l, line_t *application)
{
    if (! tunnelDispatchAdmitCallback(application, t))
    {
        tunnelCompleteFinish(t, l);
        return;
    }
    stream_input_t *stream = inputStream(tunnelInput(t, l, false));
    if (drainUdp(t, l, application, stream, true) == kInputBlocked || l->aborting)
        return;
    if (streamAvailable(stream))
    {
        tunnelFailLine(t, l);
        return;
    }
    tunnelCompleteFinish(t, l);
}

void vlessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed || ! tunnelInputHasItem(t, l, false))
        return;
    if (! ls->response_complete)
    {
        tunnelFailLine(t, l);
        return;
    }
    assert(ls->kind == kVlessClientLineKindUdpCarrier);
    tunnelDeferFinish(t, l);
    finishUdp(t, l, ls->application_line);
}

void vlessclientProgress(tunnel_t *t, line_t *line)
{
    vlessclient_lstate_t *ls = lineGetState(line, t);
    if (ls->carrier_line)
    {
        proxyClientApplicationProgress(t, line, ls->carrier_line);
        return;
    }
    if (! ls->application_line)
        return;
    if (tunnelFinishIsDeferred(t, line))
    {
        finishUdp(t, line, ls->application_line);
        return;
    }
    pairedPressureProgress(t, line, ls->application_line, true);
    if (tunnelNotified(t, line, true, kNotifyPressure) && firstPayloadWindowIsDue(&ls->first_payload))
        vlessclientSendIdleHeader(ls);
}
