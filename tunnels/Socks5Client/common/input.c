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
        {
            socks5clientSendAuthRequest(t, l, ls);
            return true;
        }
        LOGE("Socks5Client: proxy requested username/password authentication but no credentials are configured");
    }
    else if (method == kSocks5NoAcceptable)
        LOGE("Socks5Client: proxy rejected all advertised authentication methods");
    else
        LOGE("Socks5Client: proxy selected unsupported auth method 0x%02x", method);

    tunnelCloseFrom(t, l);
    return false;
}

static bool parseCommandReply(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    if (available < 4)
        return true;

    const uint8_t *header = streamPeek(stream, min(available, (size_t) 5));
    if (header == NULL)
        return false;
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

    const size_t reply_len = socks5CommandLength(header, available);
    if (reply_len == 0)
    {
        LOGE("Socks5Client: unsupported command reply address type 0x%02x", header[3]);
        goto reject;
    }
    if (available < reply_len)
        return true;

    if (ls->kind == kSocks5ClientLineKindDirect)
    {
        // CONNECT ignores the bound address, including an empty bound domain.
        streamConsume(stream, reply_len);
        ls->phase = kSocks5ClientPhaseEstablished;
        return true;
    }

    assert(ls->kind == kSocks5ClientLineKindUdpControl);
    const uint8_t *reply = streamPeek(stream, reply_len);
    if (reply == NULL)
        return false;
    socks_address_t              relay;
    const socks_address_result_t parsed = socksAddressDecode(reply + 3, reply_len - 3, &relay);
    streamConsume(stream, reply_len);
    if (parsed != kSocksAddressComplete || relay.port == 0 || ! socks5AddressCanRoute(&relay))
    {
        LOGE("Socks5Client: invalid UDP relay endpoint");
        goto reject;
    }

    // Ignore control tails once the relay is published.
    ls->phase = kSocks5ClientPhaseEstablished;
    return socks5clientStartUdpRelayLine(t, l, ls, &relay);

reject:
    tunnelCloseFrom(t, l);
    return false;
}

static bool parseHandshakeInput(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, stream_input_t *stream)
{
    while (ls->phase == kSocks5ClientPhaseWaitMethod || ls->phase == kSocks5ClientPhaseWaitAuth)
    {
        if (streamAvailable(stream) < 2)
            return true;

        const uint8_t *reply = streamPeek(stream, 2);
        if (reply == NULL)
            return false;
        const uint8_t version = reply[0];
        const uint8_t result  = reply[1];
        streamConsume(stream, 2);

        if (ls->phase == kSocks5ClientPhaseWaitMethod)
        {
            if (! handleMethodReply(t, l, ls, version, result))
                return false;
            continue;
        }
        if (version != kSocks5AuthVersion || result != 0)
        {
            LOGE("Socks5Client: proxy authentication failed");
            tunnelCloseFrom(t, l);
            return false;
        }
        if (! socks5clientSendCommand(t, l, ls))
            return false;
    }

    if (ls->phase == kSocks5ClientPhaseWaitCommand)
        return parseCommandReply(t, l, ls, stream);
    return true;
}

void socks5clientDrainHandshakeInput(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (! parseHandshakeInput(t, l, ls, stream) || ls->phase != kSocks5ClientPhaseEstablished)
        return;
    if (ls->kind == kSocks5ClientLineKindUdpControl)
    {
        while (inputHasItem(input))
            inputDrop(input);
        return;
    }

    /* A coalesced CONNECT body precedes queued replies and may still be in a pipe. */
    tunnelRequireControlInput(t, l, false, false);
    while (inputHasItem(input))
        inputForward(input);
    tunnelStartupOpen(t, l, true);
}
