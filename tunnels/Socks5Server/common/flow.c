#include "internal.h"

bool socks5serverOpenTcp(tunnel_t *t, line_t *l, socks5server_lstate_t *ls)
{
    ls->phase            = kSocks5ServerPhaseConnectStarting;
    ls->next_initialized = true;
    tunnelNextUpstreamInit(t, l);
    /* A rejected backend's queued Finish owns the failure reply. */
    if (! tunnelNeighborIsAttached(t, l, true))
        return false;
    if (ls->pending_read_pause)
    {
        ls->pending_read_pause = false;
        tunnelNextUpstreamPause(t, l);
        if (! tunnelNeighborIsAttached(t, l, true))
            return false;
    }
    /* Reverse replies already wait in dispatch. Address success to the
     * source before retiring the parser, ahead of any forwarded reply. */
    ls->phase              = kSocks5ServerPhaseTcpEstablished;
    ls->connect_reply_sent = true;
    tunnelPrevDownstreamPayload(t, l, socks5serverCreateCommandReply(l, kSocks5ReplySucceeded, NULL));
    while (! bufferstreamIsEmpty(&ls->in_stream))
        tunnelNextUpstreamPayload(t, l, bufferstreamTakeChunk(&ls->in_stream));
    tunnelMakeTransparent(t, l, socks5serverCleanup);
    return true;
}
