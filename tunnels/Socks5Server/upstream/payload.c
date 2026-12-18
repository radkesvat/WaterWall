#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Payload");
    socks5server_lstate_t *ls = lineGetState(l, t);

    assert(ls->kind != kSocks5ServerLineKindUdpRemote);
    switch (ls->kind)
    {
    case kSocks5ServerLineKindControlTcp:
        if (sbufGetLength(buf) == 0 || ls->phase == kSocks5ServerPhaseClosing ||
            ls->phase == kSocks5ServerPhaseUdpControl || ls->phase == kSocks5ServerPhaseConnectStarting)
        {
            lineReuseBuffer(l, buf);
            return;
        }
        buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
        bufferstreamPush(&ls->in_stream, buf);
        discard socks5serverControlDrainInput(t, l, ls);
        return;

    case kSocks5ServerLineKindUdpClient:
        socks5serverHandleUdpClientPayload(t, l, ls, buf);
        return;

    case kSocks5ServerLineKindRejected:
        lineReuseBuffer(l, buf);
        return;

    case kSocks5ServerLineKindNone:
    default:
        tunnelNextUpStreamPayload(t, l, buf);
        return;
    }
}
