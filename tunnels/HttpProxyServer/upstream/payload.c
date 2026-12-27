#include "internal.h"

void httpproxyserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    hpsReceive(lineGetState(l, t), kHpsUpstream, buf);
}

static void startRoute(hps_session_t *s, tunnel_t *entry)
{
    s->connect_at = hpsNowMs(s);
    tunnelSelectUpstreamInit(s->t, s->line, entry);
    /* A client Pause can precede the request. Publish it only after
     * selecting the branch, including the fallback entry. */
    hps_direction_state_t *down = &s->directions[kHpsDownstream];
    if (down->paused)
    {
        down->read_paused = true;
        tunnelNextUpstreamPause(s->t, s->line);
    }
    /* Let a rejection during Init win before committing CONNECT. A
     * parked banner or an upload waiting for 200 cannot prove readiness. */
    if (s->phase == kHpsConnect &&
        ! tunnelDecide(s->t, s->line, false, kTunnelDecisionDeliveryOrParked, false, &s->startup, hpsRun, s))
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

    hps_tstate_t *ts       = hpsSettings(s);
    char *original = NULL;
    if (ts->fallback && ts->auth_mode != kHpsAuthNone)
    {
        original = memoryAllocate((size_t) n + 1);
        memoryCopy(original, block, (size_t) n + 1);
    }
    hps_header_t h;
    unsigned     error          = hpsParseHeader(block, (size_t) n, false, false, &h);
    s->http10                   = h.http10;
    char          username[256] = {0}, password[256] = {0}, key[512] = {0};
    user_handle_t identity = {0};
    bool          fallback = false;
    if (! error && ts->auth_mode != kHpsAuthNone)
    {
        hps_auth_result_t result = hpsEvaluateAuth(ts, h.credentials, username, password, key, &identity);
        fallback                 = original && (result == kHpsAuthDenied || result == kHpsAuthUnavailable);
        if (! fallback && result != kHpsAuthAccepted)
            error = result == kHpsAuthUnavailable ? 503 : 407;
        else if (! fallback && lineGetUserAuthCount(s->line) >= kLineMaxUsers)
            error = 503;
    }

    address_context_t *dest = lineGetDestinationAddressContext(s->line);
    if (fallback)
    {
        s->phase = kHpsFallback;
        if (hpsQueueOutput(s, kHpsUpstream, original, (size_t) n))
        {
            addresscontextReset(dest);
            addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
            lineMarkFallback(s->line);
            startRoute(s, ts->fallback);
        }
        else
            error = 503;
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
    if (original)
    {
        memoryZero(original, (size_t) n + 1);
        memoryFree(original);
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
