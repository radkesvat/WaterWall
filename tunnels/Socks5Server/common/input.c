#include "internal.h"

#include "loggers/network_logger.h"

static void rejectControl(tunnel_t *t, line_t *l, sbuf_t *reply)
{
    socks5server_lstate_t *ls = lineGetState(l, t);
    ls->phase                 = kSocks5ServerPhaseClosing;
    tunnelPrevDownstreamPayload(t, l, reply);
    tunnelCloseFrom(t, l);
}

static void rejectCommand(tunnel_t *t, line_t *l, uint8_t status)
{
    rejectControl(t, l, socks5serverCreateCommandReply(l, status, NULL));
}

/* Only a completed stage can advance to the next message in this delivery.
 * Publish the phase and identity before submitting each successful reply. */
static bool parseMethod(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    if (available < 2)
        return false;

    const uint8_t *header = streamPeek(stream, 2);
    if (header == NULL)
        return false;
    if (header[0] != kSocks5Version)
    {
        tunnelCloseFrom(t, l);
        return false;
    }

    const uint8_t count = header[1];
    if (available < 2U + count)
        return false;

    const socks5server_tstate_t *ts       = tunnelGetState(t);
    const uint8_t                method   = ts->no_auth ? kSocks5NoAuthMethod : kSocks5UserPassMethod;
    const uint8_t               *greeting = streamPeek(stream, 2U + count);
    if (greeting == NULL)
        return false;
    const bool offered = memchr(greeting + 2U, method, count) != NULL;
    streamConsume(stream, 2U + count);

    if (! offered)
    {
        socks5serverLogAuthRejected(
            t, l, 0, ts->no_auth ? "no-auth method not offered" : "username-password method not offered");
        rejectControl(t, l, socks5serverCreateMethodReply(l, kSocks5NoAcceptable));
        return false;
    }

    ls->phase = ts->no_auth ? kSocks5ServerPhaseWaitRequest : kSocks5ServerPhaseWaitAuth;
    if (ts->no_auth)
        lineAddUser(l, &ls->user_handle, NULL, NULL);
    tunnelPrevDownstreamPayload(t, l, socks5serverCreateMethodReply(l, method));
    return true;
}

static bool parseAuthentication(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    if (available < 2)
        return false;

    const uint8_t *header = streamPeek(stream, 2);
    if (header == NULL)
        return false;
    if (header[0] != kSocks5AuthVersion)
    {
        socks5serverLogAuthRejected(t, l, 0, "invalid username-password auth version");
        tunnelCloseFrom(t, l);
        return false;
    }

    const uint8_t username_len    = header[1];
    const size_t  password_offset = 2U + username_len + 1;
    if (available < password_offset)
        return false;
    const uint8_t *name = streamPeek(stream, password_offset);
    if (name == NULL)
        return false;
    const uint8_t password_len = name[password_offset - 1];
    if (available < password_offset + password_len)
        return false;

    const uint8_t *auth = streamPeek(stream, password_offset + password_len);
    if (auth == NULL)
        return false;
    const uint8_t *username = auth + 2U;
    const uint8_t *password = auth + password_offset;
    const bool     authenticated =
        socks5serverAuthenticateAndPublish(t, l, username, username_len, password, password_len, &ls->user_handle);
    streamConsume(stream, password_offset + password_len);

    sbuf_t *reply = socks5serverCreateAuthReply(l, authenticated ? 0x00 : 0x01);
    if (! authenticated)
    {
        rejectControl(t, l, reply);
        return false;
    }

    ls->phase = kSocks5ServerPhaseWaitRequest;
    tunnelPrevDownstreamPayload(t, l, reply);
    return true;
}

static void startConnect(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, const address_context_t *target)
{
    const socks5server_tstate_t *ts = tunnelGetState(t);
    if (! addresscontextHasPort(target))
    {
        if (ts->verbose)
            LOGW("Socks5Server: rejected CONNECT request with zero destination port");
        rejectCommand(t, l, kSocks5ReplyAddrNotSupported);
        return;
    }

    address_context_t *destination = lineGetDestinationAddressContext(l);
    addresscontextCopy(destination, target);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    socks5serverOpenTcp(t, l, ls);
}

static void startUdpAssociation(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, const address_context_t *target)
{
    const socks5server_tstate_t *ts            = tunnelGetState(t);
    uint16_t                     assigned_port = 0;
    linePreferOrdinaryReadBoth(l);
    if (! socks5serverRegisterUdpAssociation(t, l, &ls->user_handle, target, &assigned_port))
    {
        LOGW("Socks5Server: failed to create a dynamic UDP association");
        rejectCommand(t, l, kSocks5ReplyGeneralFailure);
        return;
    }
    LOGD("Socks5Server: opened dynamic UDP association endpoint on worker %u port %u",
         (unsigned int) lineGetWID(l),
         (unsigned int) assigned_port);

    address_context_t bind_ctx = {0};
    addresscontextSetIpPort(&bind_ctx, &ts->udp_reply_ip, assigned_port);
    sbuf_t *reply = socks5serverCreateCommandReply(l, kSocks5ReplySucceeded, &bind_ctx);
    addresscontextReset(&bind_ctx);

    /* The TCP line only keeps the association alive. Datagrams arrive separately. */
    ls->phase      = kSocks5ServerPhaseUdpControl;
    input_t *input = tunnelInput(t, l, true);
    while (inputHasItem(input))
        inputDrop(input);
    tunnelPrevDownstreamPayload(t, l, reply);
}

static void parseRequest(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    if (available < 4)
        return;

    const uint8_t *header = streamPeek(stream, min(available, (size_t) 5));
    if (header == NULL)
        return;
    if (header[0] != kSocks5Version || header[2] != 0)
    {
        rejectCommand(t, l, kSocks5ReplyGeneralFailure);
        return;
    }
    const size_t peek = socks5CommandLength(header, available);
    if (peek == 0 || (available >= 5 && header[3] == kSocksAddressDomain && header[4] == 0))
    {
        rejectCommand(t, l, kSocks5ReplyAddrNotSupported);
        return;
    }
    if (available < peek)
        return;
    const uint8_t *request = streamPeek(stream, peek);
    if (request == NULL)
        return;
    const uint8_t command = request[1];

    address_context_t            target   = {0};
    size_t                       consumed = 0;
    const socks_address_result_t parsed   = socks5serverParseAddressBytes(request + 3, peek - 3, &target, &consumed);
    if (parsed == kSocksAddressNeedMore)
        return;
    if (parsed == kSocksAddressInvalid)
    {
        rejectCommand(t, l, kSocks5ReplyAddrNotSupported);
        return;
    }

    streamConsume(stream, 3 + consumed);

    const socks5server_tstate_t *ts = tunnelGetState(t);
    if (command == kSocks5CommandConnect && ts->allow_connect)
        startConnect(t, l, ls, &target);
    else if (command == kSocks5CommandUdpAssoc && ts->allow_udp)
        startUdpAssociation(t, l, ls, &target);
    else
        rejectCommand(t, l, kSocks5ReplyCmdNotSupported);

    /* The decoded target belongs to this frame, even if a callback closed the line. */
    addresscontextReset(&target);
}

void socks5serverControlDrainInput(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (ls->phase == kSocks5ServerPhaseWaitMethod && ! parseMethod(t, l, ls, stream))
        return;
    if (ls->phase == kSocks5ServerPhaseWaitAuth && ! parseAuthentication(t, l, ls, stream))
        return;
    /* A successful CONNECT hands the slot over to the dispatcher. */
    assert(ls->phase == kSocks5ServerPhaseWaitRequest);
    parseRequest(t, l, ls, stream);
}
