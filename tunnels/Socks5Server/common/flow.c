#include "internal.h"

bool socks5serverOpenTcp(tunnel_t *t, line_t *l, socks5server_lstate_t *ls)
{
    ls->phase = kSocks5ServerPhaseConnectStarting;
    tunnelNextUpstreamInit(t, l);
    /* A rejected backend's queued Finish owns the failure reply. */
    if (! tunnelCanSend(t, l, true))
        return false;
    /* Reverse replies already wait in dispatch. Address success to the
     * source before retiring the parser, ahead of any forwarded reply. */
    ls->phase              = kSocks5ServerPhaseTcpEstablished;
    ls->connect_reply_sent = true;
    tunnelPrevDownstreamPayload(t, l, socks5serverCreateCommandReply(l, kSocks5ReplySucceeded, NULL));
    input_t *input = tunnelInput(t, l, true);
    while (inputHasItem(input))
        inputForward(input);
    tunnelMakeTransparent(t, l);
    return true;
}
