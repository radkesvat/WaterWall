#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Finish");
    socks5server_lstate_t *ls = lineGetState(l, t);

    if (ls->kind == kSocks5ServerLineKindControlTcp && ls->phase == kSocks5ServerPhaseConnectStarting &&
        ! ls->connect_reply_sent && tunnelCanSend(t, l, false))
    {
        // A rejected CONNECT still owes one reply before onward Finish.
        ls->phase              = kSocks5ServerPhaseClosing;
        ls->connect_reply_sent = true;
        tunnelPrevDownstreamPayload(t, l, socks5serverCreateCommandReply(l, kSocks5ReplyGeneralFailure, NULL));
        return;
    }

    if (ls->kind == kSocks5ServerLineKindUdpClient || ls->kind == kSocks5ServerLineKindRejected)
    {
        LOGF("Socks5Server: downstream Finish reached a UDP line whose next side was never initialized");
        abortProgramNow(1);
    }

    if (l->is_packet_line)
    {
        socks5serverLinestateDestroy(ls);
        tunnelPrevDownstreamFinish(t, l);
    }
}
