#include "internal.h"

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
    if (application_ls->udp_line == NULL || ! lineIsAlive(application_ls->udp_line))
    {
        lineReuseBuffer(application_l, buf);
        return false;
    }

    if (! socks5WrapUdpPayload(application_l, &buf, &application_ls->target_addr))
    {
        lineReuseBuffer(application_l, buf);
        socks5clientCloseLineBidirectional(t, application_l);
        return false;
    }

    return lineCallWithRefWithBuf(application_ls->udp_line, tunnelNextUpStreamPayload, t, buf);
}

bool socks5clientStartUdpRelayLine(tunnel_t *t, line_t *control_l, socks5client_lstate_t *control_ls,
                                   const socks_address_t *relay_addr)
{
    line_t *application_l = control_ls->application_line;
    if (application_l == NULL || ! lineIsAlive(application_l))
    {
        socks5clientCloseLineBidirectional(t, control_l);
        return false;
    }

    // Relay callbacks and the first datagram can synchronously close all three lines.
    lineRef(control_l);
    lineRef(application_l);
    socks5client_lstate_t *application_ls = lineGetState(application_l, t);
    line_t                *udp_l          = createInternalLine(t, application_l, kSocks5ClientLineKindUdpRelay);
    socks5AddressToContext(relay_addr, lineGetDestinationAddressContext(udp_l));
    setLineProtocol(udp_l, IP_PROTO_UDP);
    addresscontextSetDestinationPinned(lineGetDestinationAddressContext(udp_l), true);
    application_ls->udp_line = udp_l;

    bool ready = lineCallWithRef(udp_l, tunnelNextUpStreamInit, t);
    if (ready && lineIsAlive(application_l) && socks5clientHasLineState(t, application_l) &&
        application_ls->prev_paused)
        ready = lineCallWithRef(udp_l, tunnelNextUpStreamPause, t);

    if (ready && lineIsAlive(control_l) && lineIsAlive(application_l) && socks5clientHasLineState(t, application_l))
    {
        // A payload-dependent router needs the first datagram to produce relay Est.
        application_ls->phase           = kSocks5ClientPhaseEstablished;
        const socks5client_tstate_t *ts = tunnelGetState(t);
        if (ts->verbose)
            LOGD("Socks5Client: SOCKS5 UDP association completed");
        discard socks5clientDrainPending(t, application_l);
    }
    else if (lineIsAlive(control_l))
        socks5clientCloseLineBidirectional(t, control_l);

    const bool control_alive = lineIsAlive(control_l) && socks5clientHasLineState(t, control_l);
    lineUnref(application_l);
    lineUnref(control_l);
    return control_alive;
}

void socks5clientStartUdpAssociation(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    lineRef(l);

    line_t                *control_l  = createInternalLine(t, l, kSocks5ClientLineKindUdpControl);
    socks5client_lstate_t *control_ls = lineGetState(control_l, t);

    setLineProtocol(control_l, IP_PROTO_TCP);

    ls->control_line = control_l;

    if (lineCallWithRef(control_l, tunnelNextUpStreamInit, t) && lineIsAlive(l) && socks5clientHasLineState(t, l))
    {
        control_ls->greeting_due = true;
        discard socks5clientMaybeSendGreeting(t, control_l);
    }
    lineUnref(l);
}

bool socks5clientForwardUdpApplicationPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf)
{
    if (ls->phase == kSocks5ClientPhaseEstablished && ! ls->next_paused && ! ls->draining_up &&
        bufferqueueGetEntryCount(&ls->pending_up) == 0)
        return socks5clientForwardUdpPayloadToRelay(t, l, ls, buf);

    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    return socks5clientQueuePayload(t, l, buf) && socks5clientDrainPending(t, l);
}

bool socks5clientHandleUdpRelayPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf)
{
    line_t *application_l = ls->application_line;
    if (application_l == NULL || ! lineIsAlive(application_l))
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
            socks5clientCloseLineBidirectional(t, l);
        return result == kSocks5DatagramDrop;
    }

    sbufShiftRight(buf, 3 + source.consumed);
    return lineCallWithRefWithBuf(application_l, tunnelPrevDownStreamPayload, t, buf);
}
