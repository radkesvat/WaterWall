#include "internal.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

void socks5clientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5client_lstate_t *ls = lineGetState(l, t);

    assert(ls->kind != kSocks5ClientLineKindUdpApplication);
    if (ls->phase == kSocks5ClientPhaseClosing ||
        (ls->kind != kSocks5ClientLineKindDirect && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->kind == kSocks5ClientLineKindUdpRelay)
    {
        discard socks5clientHandleUdpRelayPayload(t, l, ls, buf);
        return;
    }

    if (sbufGetLength(buf) == 0 ||
        (ls->kind == kSocks5ClientLineKindUdpControl && ls->phase == kSocks5ClientPhaseEstablished))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->phase == kSocks5ClientPhaseEstablished)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }

    bufferstreamPush(&ls->in_stream, sbufEnsureOrdinary(lineGetBufferPool(l), buf));
    socks5clientDrainHandshakeInput(t, l, ls);
}
