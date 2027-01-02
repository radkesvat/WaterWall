#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"

input_result_t trojanclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
    {
        inputForward(input);
        return kInputReady;
    }
    if (! ls->peer || ! tunnelDispatchAdmitCallback(ls->peer, t))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    return trojanclientDrainUdp(t, l, ls->peer, stream, false);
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
    if (! ls->peer || ! tunnelInputHasItem(t, l, false))
        return;
    assert(ls->kind == kTrojanClientLineKindUdpCarrier);
    tunnelDeferFinish(t, l);
    finishUdp(t, l, ls->peer);
}

void trojanclientProgress(tunnel_t *t, line_t *line)
{
    trojanclient_lstate_t *ls = lineGetState(line, t);
    if (! ls->peer)
        return;
    if (ls->kind == kTrojanClientLineKindUdpApplication)
    {
        proxyClientApplicationProgress(t, line, ls->peer);
        return;
    }
    if (tunnelFinishIsDeferred(t, line))
    {
        finishUdp(t, line, ls->peer);
        return;
    }
    pairedPressureProgress(t, line, ls->peer, true);
    if (tunnelNotified(t, line, true, kNotifyPressure) && firstPayloadWindowIsDue(&ls->first_payload))
        trojanclientSendIdleHeader(ls);
}
