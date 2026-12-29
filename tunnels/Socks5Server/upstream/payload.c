#include "internal.h"

input_result_t socks5serverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Payload");
    socks5server_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kSocks5ServerLineKindUdpRemote);
    switch (ls->kind)
    {
    case kSocks5ServerLineKindControlTcp:
        if (ls->phase == kSocks5ServerPhaseClosing || ls->phase == kSocks5ServerPhaseUdpControl ||
            ls->phase == kSocks5ServerPhaseConnectStarting)
        {
            while (inputHasItem(input))
                inputDrop(input);
        }
        else
            socks5serverControlDrainInput(t, l, ls, input);
        break;
    case kSocks5ServerLineKindUdpClient:
        socks5serverHandleUdpClientPayload(t, l, ls, inputTake(input));
        break;
    case kSocks5ServerLineKindRejected:
        inputDrop(input);
        break;
    default:
        inputForward(input);
        break;
    }
    return kInputReady;
}
