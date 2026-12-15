#include "internal.h"

#include "loggers/network_logger.h"

typedef enum socks5_input_result_e
{
    kSocks5InputNeedMore,
    kSocks5InputAdvanced,
    kSocks5InputClosed
} socks5_input_result_t;

/* Publish the new phase and identity before handing off a successful reply.
 * A reentrant Finish can retire our state while the borrowed line is still alive. */
static socks5_input_result_t sendControlReply(tunnel_t *t, line_t *l, sbuf_t *reply)
{
    if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, reply) || ! socks5serverHasControlState(t, l))
        return kSocks5InputClosed;
    return kSocks5InputAdvanced;
}

static socks5_input_result_t rejectCommand(tunnel_t *t, line_t *l, uint8_t status)
{
    socks5serverCloseControlLine(t, l, kSocks5ServerCloseInternal, status, NULL);
    return kSocks5InputClosed;
}

static socks5_input_result_t parseMethod(tunnel_t *t, line_t *l, socks5server_lstate_t *ls)
{
    uint8_t      header[2];
    const size_t available = bufferstreamGetLength(&ls->in_stream);
    if (available < sizeof(header))
        return kSocks5InputNeedMore;

    bufferstreamCopyBytesAt(&ls->in_stream, 0, header, sizeof(header));
    if (header[0] != kSocks5Version)
    {
        socks5serverCloseControlLineBidirectional(t, l);
        return kSocks5InputClosed;
    }

    const uint8_t count = header[1];
    if (available < sizeof(header) + count)
        return kSocks5InputNeedMore;

    const socks5server_tstate_t *ts       = tunnelGetState(t);
    const uint8_t                method   = ts->no_auth ? kSocks5NoAuthMethod : kSocks5UserPassMethod;
    sbuf_t                      *greeting = socks5ReadPrefix(l, &ls->in_stream, sizeof(header) + count);
    const bool                   offered  = memchr(sbufGetRawPtr(greeting) + sizeof(header), method, count) != NULL;
    lineReuseBuffer(l, greeting);

    if (! offered)
    {
        socks5serverLogAuthRejected(
            t, l, 0, ts->no_auth ? "no-auth method not offered" : "username-password method not offered");
        sbuf_t *reply = socks5serverCreateMethodReply(l, kSocks5NoAcceptable);
        socks5serverCloseControlLine(t, l, kSocks5ServerCloseInternal, -1, reply);
        return kSocks5InputClosed;
    }

    ls->phase = ts->no_auth ? kSocks5ServerPhaseWaitRequest : kSocks5ServerPhaseWaitAuth;
    if (ts->no_auth)
        lineAddUser(l, &ls->user_handle, NULL, NULL);
    return sendControlReply(t, l, socks5serverCreateMethodReply(l, method));
}

static socks5_input_result_t parseAuthentication(tunnel_t *t, line_t *l, socks5server_lstate_t *ls)
{
    uint8_t      header[2];
    const size_t available = bufferstreamGetLength(&ls->in_stream);
    if (available < sizeof(header))
        return kSocks5InputNeedMore;

    bufferstreamCopyBytesAt(&ls->in_stream, 0, header, sizeof(header));
    if (header[0] != kSocks5AuthVersion)
    {
        socks5serverLogAuthRejected(t, l, 0, "invalid username-password auth version");
        socks5serverCloseControlLineBidirectional(t, l);
        return kSocks5InputClosed;
    }

    const uint8_t username_len    = header[1];
    const size_t  password_offset = sizeof(header) + username_len + 1;
    if (available < password_offset)
        return kSocks5InputNeedMore;
    const uint8_t password_len = bufferstreamViewByteAt(&ls->in_stream, password_offset - 1);
    if (available < password_offset + password_len)
        return kSocks5InputNeedMore;

    sbuf_t        *auth     = socks5ReadPrefix(l, &ls->in_stream, password_offset + password_len);
    const uint8_t *username = sbufGetRawPtr(auth) + sizeof(header);
    const uint8_t *password = sbufGetRawPtr(auth) + password_offset;
    const bool     authenticated =
        socks5serverAuthenticateAndPublish(t, l, username, username_len, password, password_len, &ls->user_handle);
    lineReuseBuffer(l, auth);

    sbuf_t *reply = socks5serverCreateAuthReply(l, authenticated ? 0x00 : 0x01);
    if (! authenticated)
    {
        socks5serverCloseControlLine(t, l, kSocks5ServerCloseInternal, -1, reply);
        return kSocks5InputClosed;
    }

    ls->phase = kSocks5ServerPhaseWaitRequest;
    return sendControlReply(t, l, reply);
}

static socks5_input_result_t startConnect(tunnel_t *t, line_t *l, socks5server_lstate_t *ls,
                                          const address_context_t *target)
{
    const socks5server_tstate_t *ts = tunnelGetState(t);
    if (! addresscontextHasPort(target))
    {
        if (ts->verbose)
            LOGW("Socks5Server: rejected CONNECT request with zero destination port");
        return rejectCommand(t, l, kSocks5ReplyAddrNotSupported);
    }

    address_context_t *destination = lineGetDestinationAddressContext(l);
    addresscontextCopy(destination, target);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    /* Finish now owes next a notification. Success still waits for Init and
     * the outstanding Pause to return on a live control line. */
    ls->phase             = kSocks5ServerPhaseConnectStarting;
    ls->next_initializing = true;
    ls->next_initialized  = true;
    if (! lineCallWithRef(l, tunnelNextUpStreamInit, t) || ! socks5serverHasControlState(t, l))
        return kSocks5InputClosed;

    if (ls->pending_read_pause)
    {
        ls->pending_read_pause = false;
        if (! lineCallWithRef(l, tunnelNextUpStreamPause, t) || ! socks5serverHasControlState(t, l))
            return kSocks5InputClosed;
    }
    ls->next_initializing = false;
    return kSocks5InputAdvanced;
}

static socks5_input_result_t startUdpAssociation(tunnel_t *t, line_t *l, socks5server_lstate_t *ls,
                                                 const address_context_t *target)
{
    const socks5server_tstate_t *ts            = tunnelGetState(t);
    uint16_t                     assigned_port = 0;
    linePreferOrdinaryReadBoth(l);
    if (! socks5serverRegisterUdpAssociation(t, l, &ls->user_handle, target, &assigned_port))
    {
        LOGW("Socks5Server: failed to create a dynamic UDP association");
        return rejectCommand(t, l, kSocks5ReplyGeneralFailure);
    }
    LOGD("Socks5Server: opened dynamic UDP association endpoint on worker %u port %u",
         (unsigned int) lineGetWID(l),
         (unsigned int) assigned_port);

    address_context_t bind_ctx = {0};
    addresscontextSetIpPort(&bind_ctx, &ts->udp_reply_ip, assigned_port);
    sbuf_t *reply = socks5serverCreateCommandReply(l, kSocks5ReplySucceeded, &bind_ctx);
    addresscontextReset(&bind_ctx);

    /* The TCP line only keeps the association alive. Datagrams arrive separately. */
    ls->phase              = kSocks5ServerPhaseUdpControl;
    ls->connect_reply_sent = true;
    bufferstreamEmpty(&ls->in_stream);
    bufferqueueDestroy(&ls->pending_up);
    return sendControlReply(t, l, reply);
}

static socks5_input_result_t parseRequest(tunnel_t *t, line_t *l, socks5server_lstate_t *ls)
{
    const size_t available = bufferstreamGetLength(&ls->in_stream);
    if (available < 4)
        return kSocks5InputNeedMore;

    uint8_t      request[3 + kSocksAddressMaxEncoded];
    const size_t peek = min(sizeof(request), available);
    bufferstreamCopyBytesAt(&ls->in_stream, 0, request, peek);
    if (request[0] != kSocks5Version || request[2] != 0)
        return rejectCommand(t, l, kSocks5ReplyGeneralFailure);

    address_context_t            target   = {0};
    size_t                       consumed = 0;
    const socks_address_result_t parsed   = socks5serverParseAddressBytes(request + 3, peek - 3, &target, &consumed);
    if (parsed == kSocksAddressNeedMore)
        return kSocks5InputNeedMore;
    if (parsed == kSocksAddressInvalid)
        return rejectCommand(t, l, kSocks5ReplyAddrNotSupported);

    lineReuseBuffer(l, socks5ReadPrefix(l, &ls->in_stream, 3 + consumed));

    const socks5server_tstate_t *ts = tunnelGetState(t);
    socks5_input_result_t        result;
    if (request[1] == kSocks5CommandConnect && ts->allow_connect)
        result = startConnect(t, l, ls, &target);
    else if (request[1] == kSocks5CommandUdpAssoc && ts->allow_udp)
        result = startUdpAssociation(t, l, ls, &target);
    else
        result = rejectCommand(t, l, kSocks5ReplyCmdNotSupported);

    /* The decoded target belongs to this frame, even if a callback closed the line. */
    addresscontextReset(&target);
    return result;
}

/* Only this loop advances negotiation. Nested input follows the active stream. */
bool socks5serverControlDrainInput(tunnel_t *t, line_t *l, socks5server_lstate_t *ls)
{
    assert(! ls->input_draining);
    ls->input_draining = true;
    for (;;)
    {
        socks5_input_result_t result;
        switch (ls->phase)
        {
        case kSocks5ServerPhaseWaitMethod:
            result = parseMethod(t, l, ls);
            break;
        case kSocks5ServerPhaseWaitAuth:
            result = parseAuthentication(t, l, ls);
            break;
        case kSocks5ServerPhaseWaitRequest:
            result = parseRequest(t, l, ls);
            break;
        case kSocks5ServerPhaseConnectStarting:
            ls->input_draining = false;
            return socks5serverDrainControl(t, l);
        default:
            assert(ls->phase == kSocks5ServerPhaseUdpControl);
            ls->input_draining = false;
            return true;
        }

        if (result == kSocks5InputClosed)
            return false;
        if (result == kSocks5InputAdvanced)
            continue;

        sbuf_t *queued = bufferqueuePopFront(&ls->pending_up);
        if (queued == NULL)
        {
            ls->input_draining = false;
            return true;
        }
        bufferstreamPush(&ls->in_stream, queued);
    }
}
