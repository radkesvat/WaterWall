/* Included by http_proxy_server_lifecycle_test.c. These cases share its
 * observed client line, capture endpoints and real splice sources. */
#pragma once

static void requireRetainedBounds(hps_session_t *s)
{
    const buffer_budget_cost_t up   = lineInputCost(s->line, true);
    const buffer_budget_cost_t down = lineInputCost(s->line, false);
    require(hpsPendingBytes(s) <= hpsSettings(s)->max_pending && up.bytes >= tunnelInputBytes(proxy, s->line, true) &&
                down.bytes >= tunnelInputBytes(proxy, s->line, false) &&
                up.charge + down.charge <= bufferbudgetGetLimits(&s->line->default_budget).charge,
            "a parser or delivered suffix escaped the applicable budget");
}

static void inputCursorCases(tunnel_chain_t *chain)
{
    /* A partial chunk line and the opposite partial response header
     * coexist on one line. An empty arrival cannot release either one. */
    resetClient(chain);
    sendBytes(false, "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r");
    sendBytes(true, "HTTP/1.1 100 Continue\r\n");
    sendBytes(false, "");
    sendBytes(true, "");
    requireRetainedBounds(session());
    require(tunnelInputBytes(proxy, client, true) == 2 && tunnelInputBytes(proxy, client, false) == 23 &&
                hpsPendingBytes(session()) == 25 && ! producerPaused(0) && ! producerPaused(1),
            "partial metadata was released or blocked its only producer");
    sendBytes(true, "\r\n");
    sendBytes(false, "\nabc\r\n0\r\n\r\n");
    require(strstr(sent, "3\r\nabc\r\n0\r\n\r\n") && strstr(received, "100 Continue") &&
                ! tunnelInputHasItem(proxy, client, true) && ! tunnelInputHasItem(proxy, client, false),
            "the two stream cursors lost order or retained complete metadata");
    sendBytes(true, ok_response);
    finishCase();

    /* The configured working window still applies to a rewritten
     * request. Header expansion can exceed it before backend Init. */
    hps_tstate_t  *settings    = tunnelGetState(proxy);
    const uint32_t saved_limit = settings->max_pending, saved_header = settings->max_header;
    const size_t   limit = 65536;
    settings->max_header = settings->max_pending = (uint32_t) limit;
    char      *request                           = memoryAllocate(limit + 1);
    const char prefix[]                          = "GET http://a/ HTTP/1.1\r\nHost: a\r\nX-Fill: ";
    memoryCopy(request, prefix, sizeof(prefix) - 1);
    memorySet(request + sizeof(prefix) - 1, 'x', limit - (sizeof(prefix) - 1) - 4);
    memoryCopy(request + limit - 4, "\r\n\r\n", 5);
    resetClient(chain);
    sendBytes(false, request);
    require(! lineIsAlive(client) && ! opens && strstr(received, "503 Service Unavailable"),
            "rewritten metadata exceeded the configured pending limit");
    finishCase();
    memoryFree(request);
    settings->max_pending = saved_limit;
    settings->max_header  = saved_header;
}

#ifdef HPS_TRAILER_ALLOC_TEST
static bool           track_trailers;
static unsigned       trailer_allocations, trailer_frees;
static hps_session_t *observed_session;
static struct
{
    hps_trailer_owner_t *owner;
    bool                 header_freed;
} trailer_slots[4];
void *__real_memoryAllocate(size_t size);
void *__wrap_memoryAllocate(size_t size);
void *__wrap_memoryAllocate(size_t size)
{
    if (track_trailers && size == sizeof(hps_trailer_owner_t))
    {
        hps_trailer_owner_t *owner = __real_memoryAllocate(size);
        require(owner != NULL, "trailer allocation fixture");
        for (unsigned i = 0; i < ARRAY_SIZE(trailer_slots); ++i)
            if (! trailer_slots[i].owner)
            {
                trailer_slots[i].owner        = owner;
                trailer_slots[i].header_freed = false;
                ++trailer_allocations;
                return owner;
            }
        require(false, "trailer ownership ledger full");
    }
    return __real_memoryAllocate(size);
}
void __real_memoryFree(void *ptr);
void __wrap_memoryFree(void *ptr);
void __wrap_memoryFree(void *ptr)
{
    if (track_trailers && ptr)
        for (unsigned i = 0; i < ARRAY_SIZE(trailer_slots); ++i)
        {
            hps_trailer_owner_t *owner = trailer_slots[i].owner;
            if (! owner)
                continue;
            if (ptr == owner->storage)
            {
                require(observed_session->directions[0].trailer != owner &&
                            observed_session->directions[1].trailer != owner,
                        "header freed before owner detachment");
                for (size_t n = 0; n < owner->length; ++n)
                    require(owner->storage[n] == 0, "saved header was not wiped before free");
                require(! trailer_slots[i].header_freed, "saved header freed twice");
                trailer_slots[i].header_freed = true;
            }
            if (ptr == owner)
            {
                require(trailer_slots[i].header_freed, "trailer owner lost its saved header");
                trailer_slots[i].owner = NULL;
                ++trailer_frees;
            }
        }
    __real_memoryFree(ptr);
}
static void startTrailerTracking(void)
{
    require(! track_trailers, "nested allocation tracking");
    trailer_allocations = trailer_frees = 0;
    observed_session                    = session();
    track_trailers                      = true;
}

static void finishTrailerTracking(void)
{
    /* The fixture observation reference keeps this allocation valid through
     * slot cleanup. No independent session or reference survives the line. */
    clientClose();
    require(! lineIsAlive(client) && ! observed_session->directions[0].trailer &&
                ! observed_session->directions[1].trailer && trailer_frees == trailer_allocations,
            "trailer owners survived session cleanup");
    track_trailers   = false;
    observed_session = NULL;
    finishCase();
}

static void trailerOwnerCases(tunnel_chain_t *chain)
{
    require(sizeof(hps_session_t) < sizeof(hps_header_t), "every line reserves a parsed HTTP header");
    const char *requests[] = {"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n",
                              "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
                              "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\na",
                              "HEAD http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
                              "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n"};
    for (unsigned i = 0; i < ARRAY_SIZE(requests); ++i)
    {
        resetClient(chain);
        startTrailerTracking();
        sendBytes(false, requests[i]);
        if (i)
            sendBytes(true,
                      i == 3   ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                      : i == 4 ? "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"
                               : "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz");
        require(opens == 1 && trailer_allocations == 0, "non-chunked effective body allocated trailer ownership");
        finishTrailerTracking();
    }

    tunnel_t *saved = proxy;
    useProxy(local_proxy);
    hps_tstate_t *ts             = tunnelGetState(proxy);
    tunnel_t     *saved_fallback = ts->fallback;
    ts->fallback                 = fallback;
    resetClient(chain);
    startTrailerTracking();
    sendBytes(false, "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic !!!\r\n\r\n");
    require(fallback_opens == 1 && trailer_allocations == 0, "fallback allocated trailer context");
    finishTrailerTracking();
    ts->fallback = saved_fallback;
    useProxy(saved);

    const char *chunk_request  = "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
                                 "Connection: X-No\r\nTrailer: X-End\r\n\r\n1\r\na\r\n";
    const char *chunk_response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: X-No\r\n\r\n";
    resetClient(chain);
    startTrailerTracking();
    sendBytes(false, chunk_request);
    require(trailer_allocations == 1 && observed_session->directions[0].trailer, "chunked request lacks its owner");
    sendBytes(true, "HTTP/1.1 103 Early Hints\r\n\r\n");
    sendBytes(false, "0\r\nX-End: yes\r\n");
    require(observed_session->directions[0].trailer && trailer_frees == 0, "fragmented trailer lost context");
    sendBytes(false, "\r\nPOST http://b/later HTTP/1.1\r\nHost: b\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    require(! observed_session->directions[0].trailer && trailer_frees == 1 && trailer_allocations == 1 &&
                ! strstr(sent, "/later") && strstr(sent, "0\r\nX-End: yes\r\n\r\n"),
            "completed request kept its owner or started a pipelined upload");
    sendBytes(true, chunk_response);
    require(trailer_allocations == 2 && observed_session->directions[1].trailer, "chunked response lacks its owner");
    sendBytes(true, "1\r\nz\r\n0\r\nX-End: yes\r\n");
    require(observed_session->directions[1].trailer, "fragmented response trailer lost context");
    sendBytes(true, "\r\n");
    require(! lineIsAlive(client) && ! client->aborting && client_finishes == 1 && opens == 1 && trailer_frees == 2 &&
                trailer_allocations == 2 && strstr(received, "0\r\nX-End: yes\r\n\r\n"),
            "final trailer did not complete exactly one exchange");
    finishTrailerTracking();

    /* A final response cancels an unfinished upload even when both bodies are chunked. */
    resetClient(chain);
    startTrailerTracking();
    sendBytes(false, chunk_request);
    sendBytes(true, chunk_response);
    require(! observed_session->directions[0].trailer && observed_session->directions[1].trailer &&
                trailer_allocations == 2 && trailer_frees == 1,
            "early final response retained canceled upload context or lost response context");
    sendBytes(true, "0\r\n\r\n");
    require(! lineIsAlive(client) && trailer_frees == 2, "early final completion leaked context");
    finishTrailerTracking();

    for (unsigned down = 0; down < 2; ++down)
    {
        for (unsigned nominated = 0; nominated < 2; ++nominated)
        {
            resetClient(chain);
            startTrailerTracking();
            sendBytes(false, down ? requests[1] : chunk_request);
            if (down)
                sendBytes(true, chunk_response);
            else
                submitClientPressure(true);
            sendBytes(down, nominated ? "0\r\nX-No: bad\r\n\r\n" : "0\r\nContent-Type: bad\r\n\r\n");
            require(! observed_session->directions[down].trailer && trailer_frees == 1 && trailer_allocations == 1,
                    "forbidden trailer error retained context");
            if (! down && lineCanStartWork(client, prev))
                submitClientPressure(false);
            require(! lineIsAlive(client) && ! strstr(down ? received : sent, ": bad"),
                    "forbidden trailer was forwarded or accepted");
            finishTrailerTracking();
        }
        resetClient(chain);
        startTrailerTracking();
        sendBytes(false, down ? requests[1] : chunk_request);
        if (down)
            sendBytes(true, chunk_response);
        require(trailer_allocations == 1 && ! trailer_frees, "missing owner before forced cleanup");
        tunnelFailLine(prev, client);
        settleServer();
        require(! lineIsAlive(client) && client->aborting && ! client_finishes && trailer_frees == 1,
                "aborting a partial chunked body leaked its owner or emitted Finish");
        finishTrailerTracking();
    }

    const unsigned close_events[] = {1, 8, 3};
    for (unsigned i = 0; i < ARRAY_SIZE(close_events); ++i)
    {
        resetClient(chain);
        startTrailerTracking();
        if (i == 2)
            sendBytes(false, requests[1]);
        close_on = close_events[i];
        sendBytes(i == 2, i == 2 ? chunk_response : chunk_request);
        require(! lineIsAlive(client) && trailer_allocations == 1 && trailer_frees == 1,
                "callback close did not settle the trailer owner exactly once");
        finishTrailerTracking();
    }
}
#endif

static void splitHeaderAtHighWater(tunnel_chain_t *chain)
{
    /* A partial header cannot drain until its producer supplies the last LF. */
    enum
    {
        kLimit  = 65536,
        kPrefix = 49152
    };
    hps_tstate_t  *settings      = tunnelGetState(proxy);
    const uint32_t saved_pending = settings->max_pending, saved_header = settings->max_header;
    settings->max_pending = settings->max_header = kLimit;
    const char *starts[]                         = {"GET http://a/ HTTP/1.1\r\nHost: a\r\nX-Fill: ",
                                                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Fill: "};
    char       *prefix                           = memoryAllocate(kPrefix + 1);
    resetClient(chain);
    for (unsigned d = 0; d < ARRAY_SIZE(starts); ++d)
    {
        const size_t start = stringLength(starts[d]);
        const size_t fill  = kPrefix - start - 3;
        memoryCopy(prefix, starts[d], start);
        memorySet(prefix + start, 'x', fill);
        memoryCopy(prefix + start + fill, "\r\n\r", 4);
        submitBody(d, makeInput(client, prefix, 0));
        require(lineIsAlive(client) && ! producerPaused(d) && ! tunnelInputHeld(proxy, client, ! d) &&
                    ! (d ? received_len : opens),
                "incomplete header paused its producer or escaped before the final LF");
        sendBytes(d, "\n");
        const char *value = strstr(d ? received : sent, "X-Fill: ");
        require(value && strspn(value + sizeof("X-Fill: ") - 1, "x") == fill,
                "split header was lost or truncated at high water");
    }
    require(! lineIsAlive(client) && ! client->aborting && opens == 1 && closes == 1 && client_finishes == 1,
            "split headers did not complete one normal exchange");
    finishCase();
    memoryFree(prefix);
    settings->max_pending = saved_pending;
    settings->max_header  = saved_header;
}

static void largeDeliveries(tunnel_chain_t *chain, bool delayed, bool close_retained)
{
    resetClient(chain);
    delay_establishment = delayed;
    pause_request       = true;
    const size_t n      = SPLICE_PAYLOAD_LIMIT;
    char        *text   = memoryAllocate(n + 6000);
    char         padding[5001];
    memorySet(padding, 'h', 5000);
    padding[5000] = 0;
    int prefix    = stringNPrintf(
        text,
        n + 6000,
        "POST http://127.0.0.1:80/large HTTP/1.1\r\nHost: a\r\nX-Large: %s\r\nContent-Length: %zu\r\n\r\n",
        padding,
        n);
    for (size_t i = 0; i < n; ++i)
        text[prefix + i] = (char) ('a' + i % 23);
    text[prefix + n] = 0;
    sendBytes(false, text);
    require(lineIsAlive(client) && producerPaused(0) && request_writes && sent_len < n && ! strstr(received, "503"),
            "large request did not retain its suffix under Pause");
    requireRetainedBounds(session());
    if (close_retained)
        clientClose();
    if (lineCanStartWork(client, next))
        submitBackendPressure(false);
    const char *body = strstr(sent, "\r\n\r\n");
    require(body && strlen(body + 4) == n && memoryEqual(body + 4, text + prefix, n), "large request bytes changed");
    if (close_retained)
    {
        require(! lineIsAlive(client) && ! client->aborting && closes == 1 && ! client_finishes &&
                    sent_at_finish == sent_len,
                "client Finish lost the retained upload or reflected Finish");
        finishCase();
        memoryFree(text);
        return;
    }
    if (delayed)
    {
        require(! establishments, "large HTTP request required Est to drain after Resume");
        tunnelPrevDownstreamEst(next, client);
        settleServer();
        require(establishments == 1, "late Est did not reach the client");
    }
    prefix = stringNPrintf(text, n + 6000, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", n);
    for (size_t i = 0; i < n; ++i)
        text[prefix + i] = (char) ('A' + i % 19);
    text[prefix + n] = 0;
    pause_response   = true;
    sendBytes(true, text);
    require(lineIsAlive(client) && producerPaused(1) && client_writes && received_len < n,
            "large response did not retain its suffix under Pause");
    requireRetainedBounds(session());
    submitClientPressure(false);
    body = strstr(received, "\r\n\r\n");
    require(body && strlen(body + 4) == n && memoryEqual(body + 4, text + prefix, n), "large response bytes changed");
    require(! lineIsAlive(client) && ! client->aborting && client_finishes == 1 && closes == 1 &&
                received_at_finish == received_len && sent_at_finish == sent_len,
            "large exchange did not close both ends after its last byte");
    finishCase();
    memoryFree(text);
}

static void readPreferenceCases(tunnel_chain_t *chain)
{
    resetClient(chain);
    sendBytes(false, "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n");
    require(! opens && ! linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "partial HTTP header selected a route or changed read preferences");
    sendBytes(false, "\r\n");
    require(opens == 1 && linePrefersOrdinaryReadUpstream(client) && linePrefersOrdinaryReadDownstream(client),
            "HTTP did not request ordinary reads in both directions on the client line");
    for (unsigned mode = 0; mode < 3; ++mode)
        submitBody(false, makeInput(client, "abc", mode));
    require(splice_writes[0] == (WW_HAVE_SPLICE ? 2 : 0) && strstr(sent, "\r\n\r\nabcabcabc"),
            "HTTP lost or forwarded an unparsed upload");
    sendBytes(true, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
    for (unsigned mode = 0; mode < 3; ++mode)
        submitBody(true, makeInput(client, "xyz", mode));
    require(splice_writes[1] == (WW_HAVE_SPLICE ? 2 : 0) && strstr(received, "\r\n\r\nxyzxyzxyz") &&
                ! lineIsAlive(client) && ! client->aborting,
            "HTTP lost or forwarded an unparsed response");
    finishCase();

    resetClient(chain);
    sendBytes(false, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n");
    require(! linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "CONNECT selected ordinary reads");
    for (unsigned d = 0; d < 2; ++d)
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            sbuf_t         *b            = makeInput(client, "opaque", mode);
            const bool      splice_input = sbufIsSplice(b);
            const uintptr_t identity     = (uintptr_t) b;
            const size_t    before       = d ? received_len : sent_len;
            submitBody(d, b);
            require((d ? received_len : sent_len) == before + 6 &&
                        ! stringCompare((d ? received : sent) + before, "opaque"),
                    "CONNECT changed opaque payload");
            if (splice_input)
                require(last_wrapper[d] == identity, "CONNECT replaced a ready splice wrapper");
        }
    finishCase();
}

#if WW_HAVE_SPLICE
static bool finish_after_reply;

static input_result_t spliceReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t    *buf        = inputTake(input);
    const bool downstream = t == prev;
    require(l == client && (downstream || t == backend), "splice reached the wrong endpoint");
    recordPayload(downstream, l, buf);
    /* Reverse output must wait for the active relay, even if its sender
     * closes before the queued reply gets a turn. */
    sendBytes(! downstream, "reply");
    if (finish_after_reply)
        tunnelCloseFrom(t, l);
    else
    {
        (downstream ? submitClientPressure : submitBackendPressure)(true);
        (downstream ? submitClientPressure : submitBackendPressure)(false);
    }
    require(! (downstream ? sent_len : received_len), "a reply reentered the active relay");
    return kInputReady;
}

static void spliceRelayCases(tunnel_chain_t *chain, unsigned mode)
{
    enum
    {
        kReady,
        kPaused,
        kReplyAndResume,
        kReplyAndFinish,
        kCloseOnWrite,
        kPauseOnWrite
    };
    tunnel_t      *saved                = proxy;
    const unsigned saved_representation = representation;
    representation                      = mode;
    for (unsigned raw_fallback = 0; raw_fallback < 2; ++raw_fallback)
    {
        useProxy(raw_fallback ? local_proxy : saved);
        hps_tstate_t *ts             = tunnelGetState(proxy);
        tunnel_t     *saved_fallback = ts->fallback;
        ts->fallback                 = raw_fallback ? fallback : NULL;
        const char *request          = raw_fallback ? "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\nreplay"
                                                    : "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\nearly";
        for (unsigned d = 0; d < 2; ++d)
            for (unsigned event = kReady; event <= kPauseOnWrite; ++event)
            {
                resetClient(chain);
                delay_establishment = true;
                sendBytes(false, request);
                sendBytes(true, "banner");
                require(
                    ! establishments && ! linePrefersOrdinaryReadUpstream(client) &&
                        ! linePrefersOrdinaryReadDownstream(client) && fallback_opens == raw_fallback &&
                        ! stringCompare(sent, raw_fallback ? request : "early") &&
                        ! stringCompare(received,
                                        raw_fallback ? "banner" : "HTTP/1.1 200 Connection Established\r\n\r\nbanner"),
                    "raw startup changed the replay, banner or read preferences before Est");
                sent_len = received_len = 0;
                sent[0] = received[0] = 0;
                splice_writes[0] = splice_writes[1] = 0;
                const bool reply                    = event == kReplyAndResume || event == kReplyAndFinish;
                tunnel_t  *peer                     = backend;
                if (reply)
                {
                    finish_after_reply = event == kReplyAndFinish;
                    if (d)
                        prev->fnPayloadD = spliceReply;
                    else
                        peer->fnPayloadU = spliceReply;
                }
                if (event == kPaused)
                    (d ? submitClientPressure : submitBackendPressure)(true);
                if (event == kCloseOnWrite)
                    close_on = d ? 3 : 8;
                pause_request  = ! d && event == kPauseOnWrite;
                pause_response = d && event == kPauseOnWrite;
                sbuf_t *b      = makeInput(client, "prefix-body", mode);
                require(sbufIsSplice(b), "relay fixture expected a pipe-backed input");
                const uintptr_t identity = (uintptr_t) b;
                submitBody(d, b);
                if (reply)
                {
                    prev->fnPayloadD = previousPayload;
                    peer->fnPayloadU = backendPayload;
                    require(! stringCompare(d ? sent : received, "reply"), "the queued reverse reply was lost");
                }
                const char *output = d ? received : sent;
                if (event == kPaused)
                    require(! *output, "splice crossed Pause");
                else
                    require(splice_writes[d] == 1 && last_wrapper[d] == identity &&
                                ! stringCompare(output, "prefix-body"),
                            "ready relay replaced a splice wrapper or changed its payload");
                if (event == kPaused || event == kPauseOnWrite)
                {
                    /* WW preserves a held wrapper. Generated headers remain ordinary. */
                    sendBytes(d, "held");
                    require(! stringCompare(output, event == kPaused ? "" : "prefix-body"),
                            "paused relay released data before Resume");
                    requireOrdinarySlots();
                    (d ? submitClientPressure : submitBackendPressure)(false);
                    require(! stringCompare(output, "prefix-bodyheld"), "Resume lost or reordered a splice suffix");
                }
                if (event == kReplyAndFinish || event == kCloseOnWrite)
                    require(! lineIsAlive(client) && ! client->aborting,
                            "relay callback close did not retire the line");
                finishCase();
            }
        ts->fallback = saved_fallback;
    }
    useProxy(saved);
    representation = saved_representation;
}
#endif

static void runServerBufferCases(tunnel_chain_t *chain)
{
    inputCursorCases(chain);
    splitHeaderAtHighWater(chain);
    largeDeliveries(chain, false, false);
    largeDeliveries(chain, true, false);
    largeDeliveries(chain, false, true);
#ifdef HPS_TRAILER_ALLOC_TEST
    trailerOwnerCases(chain);
#endif
    readPreferenceCases(chain);
#if WW_HAVE_SPLICE
    spliceRelayCases(chain, 1);
    spliceRelayCases(chain, 2);
#endif
}
