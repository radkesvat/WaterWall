#include "internal.h"

input_result_t socks5clientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kSocks5ClientLineKindUdpControl && ls->kind != kSocks5ClientLineKindUdpRelay);

    if (ls->phase == kSocks5ClientPhaseClosing)
        inputDrop(input);
    else if (ls->kind == kSocks5ClientLineKindUdpApplication)
        socks5clientForwardUdpApplicationPayload(t, l, ls, inputTake(input));
    else
    {
        assert(ls->phase == kSocks5ClientPhaseEstablished);
        if (inputLength(input) == 0)
            inputDrop(input);
        else
            inputForward(input);
    }
    return kInputReady;
}
