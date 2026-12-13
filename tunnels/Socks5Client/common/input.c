#include "internal.h"

#include "loggers/network_logger.h"

static bool handleMethodReply(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, uint8_t version, uint8_t method)
{
    const socks5client_tstate_t *ts = tunnelGetState(t);
    if (version != kSocks5Version)
        LOGE("Socks5Client: invalid method reply version 0x%02x", version);
    else if (method == kSocks5NoAuthMethod)
        return socks5clientSendCommand(t, l, ls);
    else if (method == kSocks5UserPassMethod)
    {
        if (ts->username_len != 0 && ts->password_len != 0)
            return socks5clientSendAuthRequest(t, l, ls);
        LOGE("Socks5Client: proxy requested username/password authentication but no credentials are configured");
    }
    else if (method == kSocks5NoAcceptable)
        LOGE("Socks5Client: proxy rejected all advertised authentication methods");
    else
        LOGE("Socks5Client: proxy selected unsupported auth method 0x%02x", method);

    socks5clientCloseLineBidirectional(t, l);
    return false;
}

static bool parseCommandReply(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    const size_t available = bufferstreamGetLength(&ls->in_stream);
    if (available < 4)
        return true;

    uint8_t header[5];
    bufferstreamCopyBytesAt(&ls->in_stream, 0, header, min(available, sizeof(header)));
    if (header[0] != kSocks5Version || header[2] != 0)
    {
        LOGE("Socks5Client: invalid command reply version or reserved byte");
        goto reject;
    }
    if (header[1] != 0)
    {
        LOGE("Socks5Client: proxy command failed with reply code 0x%02x", header[1]);
        goto reject;
    }

    size_t reply_len;
    switch (header[3])
    {
    case kSocksAddressIpv4:
        reply_len = 4 + 4 + 2;
        break;
    case kSocksAddressIpv6:
        reply_len = 4 + 16 + 2;
        break;
    case kSocksAddressDomain:
        if (available < 5)
            return true;
        reply_len = 5 + header[4] + 2;
        break;
    default:
        LOGE("Socks5Client: unsupported command reply address type 0x%02x", header[3]);
        goto reject;
    }
    if (available < reply_len)
        return true;

    sbuf_t *reply = socks5ReadPrefix(l, &ls->in_stream, reply_len);
    if (ls->kind == kSocks5ClientLineKindDirect)
    {
        // CONNECT ignores the bound address, including an empty bound domain.
        lineReuseBuffer(l, reply);
        ls->phase = kSocks5ClientPhaseEstablished;
        return true;
    }

    assert(ls->kind == kSocks5ClientLineKindUdpControl);
    socks_address_t              relay;
    const socks_address_result_t parsed = socksAddressDecode(sbufGetRawPtr(reply) + 3, reply_len - 3, &relay);
    lineReuseBuffer(l, reply);
    if (parsed != kSocksAddressComplete || relay.port == 0)
    {
        LOGE("Socks5Client: invalid UDP relay endpoint");
        goto reject;
    }

    // Ignore control tails even if relay startup reenters the control parser.
    ls->phase = kSocks5ClientPhaseEstablished;
    return socks5clientStartUdpRelayLine(t, l, ls, &relay);

reject:
    socks5clientCloseLineBidirectional(t, l);
    return false;
}

static bool parseHandshakeInput(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    while (ls->phase == kSocks5ClientPhaseWaitMethod || ls->phase == kSocks5ClientPhaseWaitAuth)
    {
        if (bufferstreamGetLength(&ls->in_stream) < 2)
            return true;

        sbuf_t       *reply   = socks5ReadPrefix(l, &ls->in_stream, 2);
        const uint8_t version = sbufGetRawPtr(reply)[0];
        const uint8_t result  = sbufGetRawPtr(reply)[1];
        lineReuseBuffer(l, reply);

        if (ls->phase == kSocks5ClientPhaseWaitMethod)
        {
            if (! handleMethodReply(t, l, ls, version, result))
                return false;
            continue;
        }
        if (version != kSocks5AuthVersion || result != 0)
        {
            LOGE("Socks5Client: proxy authentication failed");
            socks5clientCloseLineBidirectional(t, l);
            return false;
        }
        if (! socks5clientSendCommand(t, l, ls))
            return false;
    }

    if (ls->phase == kSocks5ClientPhaseWaitCommand)
        return parseCommandReply(t, l, ls);
    return true;
}

bool socks5clientQueueReplyInput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5client_lstate_t *ls          = lineGetState(l, t);
    buffer_queue_t        *queue       = &ls->pending_down;
    const bool             bytes_full  = socks5ExceedsPendingLimit(kSocks5ClientMaxPendingDownBytes,
                                                      bufferstreamGetLength(&ls->in_stream),
                                                      bufferqueueGetLength(queue),
                                                      sbufGetLength(buf));
    const bool             charge_full = socks5ExceedsPendingLimit(kSocks5ClientMaxPendingCharge,
                                                       bufferstreamGetCharge(&ls->in_stream),
                                                       bufferqueueGetCharge(queue),
                                                       sbufGetQueueCharge(buf));
    if (bytes_full || charge_full || ! bufferqueueTryPushBack(queue, &buf))
    {
        lineReuseBuffer(l, buf);
        socks5clientCloseLineBidirectional(t, l);
        return false;
    }
    return true;
}

bool socks5clientDrainHandshakeInput(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    if (ls->input_draining)
        return true;
    ls->input_draining = true;
    for (;;)
    {
        if (! parseHandshakeInput(t, l, ls))
            return false;
        if (ls->phase == kSocks5ClientPhaseEstablished)
            break;
        if (bufferstreamGetLength(&ls->in_stream) > kSocks5ClientMaxHandshakeBytes)
        {
            socks5clientCloseLineBidirectional(t, l);
            return false;
        }
        sbuf_t *queued = bufferqueuePopFront(&ls->pending_down);
        if (queued == NULL)
        {
            ls->input_draining = false;
            return true;
        }
        bufferstreamPush(&ls->in_stream, queued);
    }
    if (ls->kind == kSocks5ClientLineKindUdpControl)
    {
        bufferstreamEmpty(&ls->in_stream);
        bufferqueueDestroy(&ls->pending_down);
        ls->input_draining = false;
        return true;
    }

    /* Finish the accepted reply's opaque tail, then its reentrant FIFO. */
    while (! bufferstreamIsEmpty(&ls->in_stream))
    {
        sbuf_t *tail = bufferstreamTakeChunk(&ls->in_stream);
        if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, tail) || ! socks5clientHasLineState(t, l))
            return false;
    }
    while (bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        sbuf_t *tail = bufferqueuePopFront(&ls->pending_down);
        if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, tail) || ! socks5clientHasLineState(t, l))
            return false;
    }
    ls->input_draining = false;
    return socks5clientDrainPending(t, l);
}
