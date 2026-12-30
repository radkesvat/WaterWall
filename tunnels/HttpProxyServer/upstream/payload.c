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
    if (s->phase == kHpsExchange)
        tunnelSetOpenFailureRole(s->t, s->line, kOpenFailureAnswer);
    tunnelSelectUpstreamInit(s->t, s->line, entry);
    /* Let a rejection during Init win before committing CONNECT. A
     * parked banner or an upload waiting for 200 cannot prove readiness. */
    if (s->phase == kHpsConnect && ! tunnelNotifyDeliveryOrParked(s->t, s->line, false, false))
        tunnelFailLine(s->t, s->line);
}

bool hpsProcessRequest(hps_session_t *s)
{
    char *block = NULL;
    int   n     = hpsReadHeader(s, kHpsUpstream, &block);
    if (! n)
        return false;
    if (n < 0)
    {
        hpsFail(s, (unsigned) -n);
        return true;
    }

    hps_tstate_t *ts = hpsSettings(s);
    hps_header_t h;
    unsigned     error          = hpsParseHeader(block, (size_t) n, false, false, &h);
    s->http10                   = h.http10;
    char          username[256] = {0}, password[256] = {0}, key[512] = {0};
    user_handle_t identity = {0};
    bool          fallback = false;
    if (! error && ts->auth_mode != kHpsAuthNone)
    {
        hps_auth_result_t result = hpsEvaluateAuth(ts, h.credentials, username, password, key, &identity);
        fallback                 = ts->fallback && (result == kHpsAuthDenied || result == kHpsAuthUnavailable);
        if (! fallback && result != kHpsAuthAccepted)
            error = result == kHpsAuthUnavailable ? 503 : 407;
        else if (! fallback && lineGetUserAuthCount(s->line) >= kLineMaxUsers)
            error = 503;
    }

    address_context_t *dest = lineGetDestinationAddressContext(s->line);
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
        startRoute(s, ts->fallback);
    }
    else if (! error && h.local_options)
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
        s->phase = h.connect ? kHpsConnect : kHpsExchange;
        if (! h.connect)
        {
            s->head                          = h.head;
            s->response_header               = true;
            s->directions[kHpsUpstream].body = h.body;
            linePreferOrdinaryReadUpstream(s->line);
            linePreferOrdinaryReadDownstream(s->line);
            if (! hpsRewriteHeaderOutput(s, &h, kHpsUpstream))
                error = 503;
            else if (h.body.kind == kHpsBodyChunked)
            {
                hpsRetainTrailer(s, kHpsUpstream, &h, block, (size_t) n);
                block = NULL;
            }
        }
        if (! error)
        {
            if (ts->auth_mode == kHpsAuthLocal)
                lineAddAuthenticatedCredentials(s->line, username, password);
            else if (ts->auth_mode == kHpsAuthTracked)
                lineAddUser(s->line, &identity, username, password);
            if (h.authority.literal)
                addresscontextSetIp(dest, &h.authority.ip);
            else
                addresscontextDomainSetByString(dest, h.authority.host);
            addresscontextSetPort(dest, h.authority.port);
            addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
            startRoute(s, s->t->next);
        }
    }
    memoryZero(password, sizeof(password));
    memoryZero(key, sizeof(key));
    if (block)
    {
        memoryZero(block, (size_t) n);
        memoryFree(block);
    }
    if (error)
        hpsFail(s, error);
    return true;
}
