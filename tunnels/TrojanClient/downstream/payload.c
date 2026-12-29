#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"

input_result_t trojanclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanClientPhaseClosed ||
        (ls->kind == kTrojanClientLineKindUdpCarrier && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
    {
        inputForward(input);
        return kInputReady;
    }
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    return trojanclientDrainUdp(t, l, ls->application_line, stream, false);
}

static void finishUdp(tunnel_t *t, line_t *l, line_t *application)
{
    if (! tunnelDispatchAdmitCallback(application, t))
    {
        tunnelCompleteFinish(t, l);
        return;
    }
    stream_input_t *stream = inputStream(tunnelInput(t, l, false));
    if (trojanclientDrainUdp(t, l, application, stream, true) == kInputBlocked || l->aborting)
        return;
    if (streamAvailable(stream))
    {
        tunnelFailLine(t, l);
        return;
    }
    tunnelCompleteFinish(t, l);
}

void trojanclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanClientPhaseClosed || ! tunnelInputHasItem(t, l, false))
        return;
    assert(ls->kind == kTrojanClientLineKindUdpCarrier);
    tunnelDeferFinish(t, l);
    finishUdp(t, l, ls->application_line);
}

void trojanclientProgress(tunnel_t *t, line_t *line)
{
    trojanclient_lstate_t *ls = lineGetState(line, t);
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
        trojanclientSendIdleHeader(ls);
}
