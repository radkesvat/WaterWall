#include "internal.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

static void setLineProtocol(line_t *l, uint8_t protocol)
{
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), protocol);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(l), protocol);
}

static line_t *createInternalLine(tunnel_t *t, line_t *application_l, socks5client_line_kind_t kind)
{
    line_t *inner_l = lineCreateForTunnel(t, lineGetWID(application_l));

    socks5client_lstate_t *inner_ls = lineGetState(inner_l, t);
    socks5clientLinestateInitialize(inner_ls, t, inner_l, kind);
    inner_ls->application_line = application_l;

    return inner_l;
}

bool socks5clientForwardUdpPayloadToRelay(tunnel_t *t, line_t *application_l, socks5client_lstate_t *application_ls,
                                          sbuf_t *buf)
{
    if (! socks5WrapUdpPayload(t, application_l, &buf, &application_ls->target_addr))
    {
        lineReuseBuffer(application_l, buf);
        tunnelCloseFrom(t, application_l);
        return false;
    }

    tunnelNextUpstreamPayload(t, application_ls->udp_line, buf);
    return true;
}

bool socks5clientStartUdpRelayLine(tunnel_t *t, line_t *control_l, socks5client_lstate_t *control_ls,
                                   const socks_address_t *relay_addr)
{
    line_t *application_l = control_ls->application_line;
    if (! application_l || ! lineCanStartWork(application_l, t) || ! tunnelCanSend(t, control_l, true))
    {
        tunnelCloseFrom(t, control_l);
        return false;
    }

    /* Publish the carrier, pin and both links before its queued Init. */
    socks5client_lstate_t *application_ls = lineGetState(application_l, t);
    line_t                *udp_l          = createInternalLine(t, application_l, kSocks5ClientLineKindUdpRelay);
    socks5AddressToContext(relay_addr, lineGetDestinationAddressContext(udp_l));
    setLineProtocol(udp_l, IP_PROTO_UDP);
    addresscontextSetDestinationPinned(lineGetDestinationAddressContext(udp_l), true);
    application_ls->udp_line = udp_l;

    application_ls->phase = kSocks5ClientPhaseEstablished;
    tunnelNextUpstreamInit(t, udp_l);
    if (application_ls->prev_paused)
        tunnelNextUpstreamPause(t, udp_l);
    const socks5client_tstate_t *ts = tunnelGetState(t);
    if (ts->verbose)
        LOGD("Socks5Client: SOCKS5 UDP association completed");
    /* Wait for queued Init and pressure, never for relay Est. */
    socks5clientDrainDatagrams(t, application_l);
    return true;
}

void socks5clientStartUdpAssociation(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    line_t                *control_l  = createInternalLine(t, l, kSocks5ClientLineKindUdpControl);
    socks5client_lstate_t *control_ls = lineGetState(control_l, t);
    setLineProtocol(control_l, IP_PROTO_TCP);
    ls->control_line = control_l;
    tunnelNextUpstreamInit(t, control_l);
    socks5clientSendGreeting(t, control_l, control_ls);
}

void socks5clientForwardUdpApplicationPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf)
{
    if (ls->phase == kSocks5ClientPhaseEstablished && ! ls->next_paused && ! wloopDeferPending(&ls->wake) &&
        ! tunnelFeedbackPending(&ls->relay_ready) && bufferqueueGetEntryCount(&ls->pending_up) == 0 &&
        ! tunnelPayloadPending(ls->udp_line, true))
    {
        if (lineCanStartWork(ls->udp_line, t) && tunnelCanSend(t, ls->udp_line, true) &&
            tunnelCanSend(t, ls->control_line, true))
            discard socks5clientForwardUdpPayloadToRelay(t, l, ls, buf);
        else
            lineReuseBuffer(l, buf);
        return;
    }

    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    socks5clientQueueDatagram(t, l, buf);
}

bool socks5clientHandleUdpRelayPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf)
{
    line_t *application_l = ls->application_line;
    const socks5client_lstate_t *application   = lineGetState(application_l, t);
    if (! tunnelDispatchAdmitCallback(application->control_line, t))
    {
        lineReuseBuffer(l, buf);
        return false;
    }

    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    // A reply source only determines where the body starts. Keep the application target unchanged.
    socks_address_t                source;
    const socks5_datagram_result_t result = socks5DecodeDatagram(sbufGetRawPtr(buf), sbufGetLength(buf), &source);
    if (result != kSocks5DatagramValid)
    {
        lineReuseBuffer(l, buf);
        if (result == kSocks5DatagramReject)
            tunnelCloseFrom(t, l);
        return result == kSocks5DatagramDrop;
    }

    sbufShiftRight(buf, 3 + source.consumed);
    tunnelPrevDownstreamPayload(t, application_l, buf);
    return true;
}
