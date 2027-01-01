#include "internal.h"

input_result_t httpproxyserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    return hpsReceive(lineGetState(l, t), kHpsUpstream, input);
}

static void startRoute(hps_session_t *s, tunnel_t *entry)
{
    s->connect_at = hpsNowMs(s);
    /* Init can reject inline. Even a complete GET can still be waiting
     * for the connection when the proxy finishes its upload. */
    if (s->phase == kHpsAwaitFinal)
        tunnelSetOpenFailureRole(s->t, s->line, kOpenFailureAnswer);
    tunnelSelectUpstreamInit(s->t, s->line, entry);
    /* Let a rejection during Init win before committing CONNECT. A
     * parked banner or an upload waiting for 200 cannot prove readiness. */
    if (s->phase == kHpsConnect && ! tunnelNotifyDeliveryOrParked(s->t, s->line, false, false))
        tunnelFailLine(s->t, s->line);
}

bool hpsProcessRequest(hps_session_t *s)
{
    hp_header_block_t *block;
    const int          n = hpsReadHeader(s, kHpsUpstream, &block);
    if (n <= 0)
        return n < 0;

    hps_tstate_t *ts            = hpsSettings(s);
    hps_header_t *h             = &block->parsed;
    unsigned      error         = hpsParseHeader(block->text, (size_t) n, false, false, h);
    s->http10                   = h->http10;
    char          username[256] = {0}, password[256] = {0}, key[512] = {0};
    user_handle_t identity = {0};
    bool          fallback = false;
    if (! error && ts->auth_mode != kHpsAuthNone)
    {
        hps_auth_result_t result = hpsEvaluateAuth(ts, h->credentials, username, password, key, &identity);
        if (ts->fallback && (result == kHpsAuthDenied || result == kHpsAuthUnavailable))
            fallback = true;
        else if (result != kHpsAuthAccepted)
            error = result == kHpsAuthUnavailable ? 503 : 407;
        else if (lineGetUserAuthCount(s->line) >= kLineMaxUsers)
            error = 503;
    }

    tunnel_t          *entry = NULL;
    address_context_t *dest  = lineGetDestinationAddressContext(s->line);
    /* The parser mutates its temporary copy. Keep the original cursor
     * untouched until authentication has selected the branch. */
    if (! fallback)
        streamConsume(inputStream(tunnelInput(s->t, s->line, true)), (size_t) n);
    if (fallback)
    {
        s->phase = kHpsFallback;
        addresscontextReset(dest);
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
        lineMarkFallback(s->line);
        entry = ts->fallback;
    }
    else if (! error && h->local_options)
    {
        s->phase     = kHpsError; /* Local response and close. */
        char reply[] = "HTTP/1.1 200 OK\r\nAllow: GET, HEAD, POST, PUT, DELETE, OPTIONS, CONNECT\r\n"
                       "Content-Length: 0\r\nConnection: close\r\n\r\n";
        reply[7]     = s->http10 ? '0' : '1';
        if (! hpsQueueOutput(s, kHpsDownstream, reply, stringLength(reply)))
            error = 503;
    }
    else if (! error)
    {
        s->phase = h->connect ? kHpsConnect : kHpsAwaitFinal;
        if (! h->connect)
        {
            s->head = h->head;
            linePreferOrdinaryReadUpstream(s->line);
            linePreferOrdinaryReadDownstream(s->line);
            if (! hpsRewriteHeaderOutput(s, h, kHpsUpstream))
                error = 503;
            else
                hpsBeginBody(s, h);
        }
        if (! error)
        {
            if (ts->auth_mode == kHpsAuthLocal)
                lineAddAuthenticatedCredentials(s->line, username, password);
            else if (ts->auth_mode == kHpsAuthTracked)
                lineAddUser(s->line, &identity, username, password);
            if (h->authority.literal)
                addresscontextSetIp(dest, &h->authority.ip);
            else
                addresscontextDomainSetByString(dest, h->authority.host);
            addresscontextSetPort(dest, h->authority.port);
            addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
            entry = s->t->next;
        }
    }
    memorySecureZero(username, sizeof(username));
    memorySecureZero(password, sizeof(password));
    memorySecureZero(key, sizeof(key));
    hpReleaseHeader(block, (size_t) n);
    if (error)
        hpsFail(s, error);
    else if (entry)
        startRoute(s, entry);
    return true;
}
