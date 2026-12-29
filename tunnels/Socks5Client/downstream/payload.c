#include "internal.h"
#include "tunnel_dispatch.h"

input_result_t socks5clientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kSocks5ClientLineKindUdpApplication);
    if (ls->phase == kSocks5ClientPhaseClosing ||
        (ls->kind != kSocks5ClientLineKindDirect && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
    {
        while (inputHasItem(input))
            inputDrop(input);
    }
    else if (ls->kind == kSocks5ClientLineKindUdpRelay)
        discard socks5clientHandleUdpRelayPayload(t, l, ls, inputTake(input));
    else if (ls->phase != kSocks5ClientPhaseEstablished)
        socks5clientDrainHandshakeInput(t, l, ls, input);
    else if (ls->kind == kSocks5ClientLineKindUdpControl || inputLength(input) == 0)
        inputDrop(input);
    else
        inputForward(input);
    return kInputReady;
}

void socks5clientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    /* A peer can decline negotiation by closing. A partial reply is malformed. */
    if (inputHasItem(tunnelInput(t, l, false)))
        tunnelFailLine(t, l);
}
