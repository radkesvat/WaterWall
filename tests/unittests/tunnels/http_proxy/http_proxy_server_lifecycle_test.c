/*
 * Covers: http proxy server lifecycle; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: runSuite
 * CTest: waterwall.http_proxy_server_lifecycle_unit
 * Organization: CONNECT, HTTP forwarding, fallback, bypass and timeout cases share one server/client fixture,
 * controlled loop time and byte/line-lifetime observers. Parser-only cases already have separate parser
 * suites.
 */
#include "AuthenticationClient/structure.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/splice_inventory.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "HttpProxyServer/internal.h"
#include "splice_buffer.h"
#include "wevent.h"

#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

/* Real pool-backed lines and callbacks; Linux tests track optional trailer ownership. */
static tunnel_t   *proxy, *prev, *next, *fallback;
static tunnel_t   *entry, *fallback_proxy, *local_proxy;
static bool        client_close_requested;
static line_t     *child_eof_requested;
static unsigned    fallback_opens, init_action, child_pauses;
static bool        in_fallback_init;
static line_t     *client, *child;
static line_t     *child_reporting_eof;
static unsigned    opens, closes, establishments, client_writes, request_writes;
static unsigned    close_on; /* 1 Init, 2 Est, 3 Payload, 4 Pause, 5 Resume */
static bool        refuse, automatic_response;
static char        received[4 * 1024 * 1024], sent[4 * 1024 * 1024];
static bool        pause_request, pause_response, delay_establishment;
static size_t      received_len;
static size_t      sent_len;
static bool        producer_paused[2];
static bool        nested_payload[2], finish_response;
static const char *nested_bytes;
/* Replay the existing HTTP/auth/lifetime cases with real pipe input as well. */
static unsigned  representation;
static uintptr_t last_wrapper[2];
static unsigned  splice_writes[2];
static bool      nested_resume, finish_request;

/* Domain invariant: inspect all four representation slots in both session
 * directions after reentry; a retained splice wrapper fails this fixture. */
static void requireOrdinarySlots(void)
{
    hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    if (! s)
        return;
    for (unsigned d = 0; d < 2; ++d)
    {
        const hps_direction_state_t *dir     = &s->directions[d];
        sbuf_t                      *slots[] = {dir->input, dir->output, dir->deferred, dir->incoming};
        for (unsigned i = 0; i < ARRAY_SIZE(slots); ++i)
            if (slots[i] && sbufIsSplice(slots[i]))
            {
                fprintf(stderr, "splice wrapper retained in HTTP session\n");
                exit(1);
            }
    }
}

static void sendBytes(line_t *l, bool downstream, const char *bytes);
static void childEof(void);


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
    observed_session                    = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    hpsRetain(observed_session);
    track_trailers = true;
}
#endif

/* Only the outer fixture root may advance the real loop. A submission
 * from a handler waits behind its caller, including fresh child Init. */
static void settleServer(void)
{
    worker_t *worker = getWorker(0);
    if (worker->dispatch.active || worker->dispatch.driving)
        return;
    for (unsigned i = 0;; ++i)
    {
        hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
        if (! wloopDeferPending(&worker->dispatch.wake) &&
            (! s || (! wloopDeferPending(&s->wake) && ! tunnelFeedbackPending(&s->child_ready))))
            return;
        require(i < 128 && wloopProcessEvents(worker->loop, 0) >= 0, "proxy server pump did not settle");
    }
}

static void clientClose(void)
{
    if (lineCanStartWork(client, prev))
        tunnelCloseFrom(prev, client, NULL);
    settleServer();
}

/* An action on the other endpoint must run in that endpoint's frame.
 * Drive it with a real control delivery, preserving all earlier events. */
static void requestClientClose(void)
{
    if (! lineCanStartWork(client, prev))
        return;
    client_close_requested = true;
    tunnelDownstreamEst(prev, client);
}

static void requestChildEof(void)
{
    child_eof_requested = child;
    tunnelUpstreamResume(fallback_opens ? fallback : next, child);
}

static void submitClientPressure(bool paused)
{
    if (paused)
        tunnelNextUpstreamPause(prev, client);
    else
        tunnelNextUpstreamResume(prev, client);
    settleServer();
}

static void submitChildPressure(line_t *l, bool paused)
{
    if (paused)
        tunnelDownstreamPause(proxy, l);
    else
        tunnelDownstreamResume(proxy, l);
    settleServer();
}

static void submitBody(line_t *source, bool downstream, sbuf_t *buf)
{
    if (downstream)
        tunnelDownstreamPayload(proxy, source, buf);
    else
        tunnelNextUpstreamPayload(prev, source, buf);
    settleServer();
}

static void previousFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == client, "callback used child as client");
    require(! child_reporting_eof || ! lineIsAlive(child_reporting_eof), "client Finish preceded child retirement");
}

static void previousEst(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == client, "Est identity");
    if (client_close_requested)
    {
        client_close_requested = false;
        clientClose();
        return;
    }
    ++establishments;
    if (close_on == 2)
        clientClose();
}

static void previousPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    require(l == client, "Payload identity");
    require(! child_reporting_eof || ! lineIsAlive(child_reporting_eof), "client Payload preceded child retirement");
    size_t n = sbufGetLength(b);
    require(n < sizeof(received) - received_len, "test output capacity");
    requireOrdinarySlots();
    last_wrapper[1] = (uintptr_t) b;
    splice_writes[1] += sbufIsSplice(b);
    sbufReadRangeToMemory(b, received + received_len, (uint32_t) n);
    received_len += n;
    received[received_len] = 0;
    ++client_writes;
    lineReuseBuffer(l, b);
    if (nested_payload[1])
    {
        nested_payload[1] = false;
        unsigned before   = client_writes;
        sendBytes(child, true, nested_bytes);
        if (nested_resume)
        {
            submitClientPressure(true);
            submitClientPressure(false);
            require(client_writes == before, "nested response bypassed active dispatch");
        }
        if (finish_response)
            requestChildEof();
    }
    if (close_on == 3)
        clientClose();
    else if (pause_response)
    {
        pause_response = false;
        submitClientPressure(true);
    }
}

static void childPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    require(! in_fallback_init, "Pause entered unfinished fallback Init");
    ++child_pauses;
    producer_paused[1] = true;
    if (close_on == 6)
        requestClientClose();
}

static void childResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    if (child_eof_requested == l)
    {
        child_eof_requested = NULL;
        childEof();
        return;
    }
    require(! in_fallback_init, "Resume entered unfinished fallback Init");
    producer_paused[1] = false;
    if (close_on == 7)
        requestClientClose();
}

static void previousPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    producer_paused[0] = true;
    if (close_on == 4)
        clientClose();
}

static void previousResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    producer_paused[0] = false;
    if (close_on == 5)
        clientClose();
}

static void childFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == child, "wrong child finished");
    require(t == (fallback_opens ? fallback : next), "wrong Finish branch");
    require(! ((hps_lstate_t *) lineGetState(l, proxy))->session, "proxy called out before detaching its child");
    ++closes;
    child = NULL;
    if (close_on == 9)
        requestClientClose();
}

static void childInit(tunnel_t *t, line_t *l)
{
    child = l;
    ++opens;
    hps_session_t *s = ((hps_lstate_t *) lineGetState(l, proxy))->session;
    require(lineIsFallback(client) == (t == fallback) && lineIsFallback(l) == (t == fallback),
            "client and child must identify the selected branch before Init");
    require(! linePrefersOrdinaryReadUpstream(l) && linePrefersOrdinaryReadDownstream(l) == (s->phase == kHpsExchange),
            "child read preference was not selected before Init");
    require(s->phase != kHpsExchange || linePrefersOrdinaryReadUpstream(client),
            "HTTP client read preference was not selected before child Init");
    require(lineGetRoutingContext(l)->local_listener_port == 8080, "listener metadata");
    require(lineGetRoutingContext(l)->peer_source_port == 54321, "peer metadata");
    require(lineGetSourceAddressContext(l)->proto_tcp, "source protocol");
    const address_context_t *destination = lineGetDestinationAddressContext(l);
    require(addresscontextGetTransportOffer(destination) == kAddressContextTransportTcp, "child TCP transport");
    if (s->phase == kHpsFallback)
        require(! addresscontextIsValid(destination) && ! addresscontextHasPort(destination),
                "fallback child endpoint");
    require(ip_addr_cmp(&lineGetSourceAddressContext(l)->ip_address, &lineGetSourceAddressContext(client)->ip_address),
            "source IP");
    if (close_on == 1)
        requestClientClose();
    else if (refuse)
    {
        childEof();
    }
    else if (! delay_establishment)
        tunnelDownstreamEst(proxy, l);
}

static sbuf_t *makeInput(line_t *l, const char *bytes, unsigned mode)
{
    const size_t n = stringLength(bytes);
#if WW_HAVE_SPLICE
    /* One page fits even the smallest Linux pipe. Large callback regressions
     * remain ordinary; their nested inputs still exercise splice admission. */
    const size_t prefix = mode == 2 ? min(n > 4096 ? n - 4096 : n / 2, (size_t) 60000) : 0;
    if (mode && n - prefix <= 4096)
    {
        sbuf_t *b = sbufCreateSplice((uint16_t) (prefix + 64));
        require(testSpliceSourceInitPipe(b) == 0, "real test pipe");
        const splice_buffer_metadata_t metadata = sbufSpliceMetadata(b);
        if (n != prefix)
            require(write(metadata.pipefd[1], bytes + prefix, n - prefix) == (ssize_t) (n - prefix), "fill real pipe");
        b->capacity = b->initial_headroom + (uint32_t) (n - prefix);
        sbufSetLength(b, (uint32_t) (n - prefix));
        sbufShiftLeft(b, (uint32_t) prefix);
        memoryCopy(sbufGetMutablePtr(b), bytes, prefix);
        return b;
    }
#else
    discard mode;
#endif
    sbuf_t *b = bufferpoolGetBestFit(lineGetBufferPool(l), (uint32_t) n, 64);
    memoryCopy(sbufGetMutablePtr(b), bytes, n);
    sbufSetLength(b, (uint32_t) n);
    return b;
}

static void sendBytes(line_t *l, bool downstream, const char *bytes)
{
    sbuf_t *b = makeInput(l, bytes, representation);
    submitBody(l, downstream, b);
    requireOrdinarySlots();
}

static void childPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    require(! in_fallback_init, "Payload entered unfinished fallback Init");
    require(l == child, "request did not use owned child");
    require(t == (fallback_opens ? fallback : next), "wrong Payload branch");
    require(sbufGetHeadroom(b) >= 64, "rewritten buffer lost chain padding");
    size_t n = sbufGetLength(b);
    require(n < sizeof(sent) - sent_len, "test request capacity");
    requireOrdinarySlots();
    last_wrapper[0] = (uintptr_t) b;
    splice_writes[0] += sbufIsSplice(b);
    sbufReadRangeToMemory(b, sent + sent_len, (uint32_t) n);
    sent_len += n;
    sent[sent_len] = 0;
    ++request_writes;
    lineReuseBuffer(l, b);
    if (nested_payload[0])
    {
        nested_payload[0] = false;
        unsigned before   = request_writes;
        sendBytes(client, false, nested_bytes);
        if (nested_resume)
        {
            submitChildPressure(child, true);
            submitChildPressure(child, false);
            require(request_writes == before, "nested request bypassed active dispatch");
        }
    }
    if (finish_request)
    {
        childEof();
        return;
    }
    if (close_on == 8)
    {
        requestClientClose();
        return;
    }
    if (pause_request)
    {
        pause_request = false;
        submitChildPressure(l, true);
    }
    if (automatic_response)
        sendBytes(l, true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
}

static void resetClient(tunnel_chain_t *chain)
{
    fallback_opens = init_action = child_pauses = 0;
    last_wrapper[0] = last_wrapper[1] = 0;
    splice_writes[0] = splice_writes[1] = 0;
    in_fallback_init                    = false;
    nested_resume = finish_request = false;
    nested_payload[0] = nested_payload[1] = finish_response = false;
    nested_bytes                                            = "NEW";
    pause_request = pause_response = delay_establishment = false;
    opens = closes = establishments = client_writes = request_writes = 0;
    received_len                                                     = 0;
    sent_len                                                         = 0;
    sent[0]                                                          = 0;
    producer_paused[0] = producer_paused[1] = false;
    received[0]                             = 0;
    close_on                                = 0;
    refuse                                  = false;
    automatic_response                      = true;
    child                                   = NULL;
    client_close_requested                  = false;
    child_eof_requested                     = NULL;
    require(proxy->chain == chain && prev->next == proxy, "active proxy was not indexed");
    client                                             = twfObservedLine(prev);
    lineGetRoutingContext(client)->local_listener_port = 8080;
    lineGetRoutingContext(client)->peer_source_port    = 54321;
    require(addresscontextSetIpAddress(lineGetSourceAddressContext(client), "127.0.0.2"), "source address");
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(client), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(client), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, client);
    require(! linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "server chose read preferences before request selection");
}

static void establishOnFirstRequest(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const bool first = request_writes == 0;
    lineRef(l);
    childPayload(t, l, buf);
    if (first && lineIsAlive(l))
        tunnelDownstreamEst(proxy, l);
    lineUnref(l);
}

static void pauseRequestDuringInit(tunnel_t *t, line_t *l)
{
    childInit(t, l);
    submitChildPressure(l, true);
    require(! request_writes && ! child_pauses, "HTTP startup entered its unfinished child Init");
}

static void pauseAfterYield(tunnel_t *t, line_t *l)
{
    childInit(t, l);
    for (unsigned i = 0; i < 130; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPause(t, l);
}

static void deferredStartup(tunnel_chain_t *chain)
{
    const char *request = "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\nearly";
    /* A client close can win before the prepared child's first turn. */
    resetClient(chain);
    automatic_response = false;
    tunnelNextUpstreamPayload(prev, client, makeInput(client, request, representation));
    hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    require(s && s->child_init_pending && wloopDeferPending(&s->wake) && ! opens,
            "child preparation did not survive the caller's turn");
    line_t *waiting = s->child;
    lineRef(waiting);
    clientClose();
    require(! opens && ! closes && ! client_writes && ! request_writes, "uninitialized child received a callback");
    twfReleaseObservedLine(waiting);
    twfReleaseObservedLine(client);

    resetClient(chain);
    automatic_response  = false;
    delay_establishment = true;
    next->fnInitU       = pauseAfterYield;
    tunnelNextUpstreamPayload(prev, client, makeInput(client, request, representation));
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && child && lineRunnableEventCount(child) > 0 &&
                ! client_writes && ! request_writes,
            "CONNECT crossed unfinished Init feedback");
    settleServer();
    require(establishments == 1 && client_writes == 1 && ! request_writes && producer_paused[0],
            "late transport Pause lost the early upload");
    submitChildPressure(child, false);
    require(request_writes == 1 && ! stringCompare(sent, "early") && ! producer_paused[0],
            "CONNECT Resume did not release its retained upload once");
    clientClose();
    twfReleaseObservedLine(client);
    next->fnInitU = childInit;
}

static void httpStartupCases(tunnel_chain_t *chain)
{
    const char *requests[] = {
        "GET http://127.0.0.1:80/start HTTP/1.1\r\nHost: ignored.test\r\n\r\n",
        "POST http://127.0.0.1:80/start HTTP/1.1\r\nHost: ignored.test\r\nContent-Length: 6\r\n\r\nold"};
    for (unsigned post = 0; post < ARRAY_SIZE(requests); ++post)
    {
        for (unsigned event = 0; event < 3; ++event)
        {
            resetClient(chain);
            automatic_response  = false;
            delay_establishment = true;
            next->fnPayloadU    = event == 1 ? establishOnFirstRequest : childPayload;
            finish_request      = event == 2;
            nested_payload[0]   = post && ! finish_request;
            nested_bytes        = "new";
            sendBytes(client, false, requests[post]);
            require(request_writes != 0, "HTTP startup waited for transport Est");
            if (finish_request)
            {
                require(! lineIsAlive(client) && ! child && ! closes && ! establishments && request_writes == 1 &&
                            strstr(received, "502 Bad Gateway"),
                        "first HTTP Payload Finish did not settle the owned child and pending request");
                twfReleaseObservedLine(client);
                continue;
            }

            hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
            require(lineIsAlive(client) && child && s && s->phase == kHpsExchange &&
                        s->child_established == (event == 1) && (s->connect_at == 0) == (event == 1) &&
                        establishments == (unsigned) (event == 1),
                    "HTTP startup changed transport establishment or its connect deadline");
            const char *body = strstr(sent, "\r\n\r\n");
            require(body && ! stringCompare(body + 4, post ? "oldnew" : "") &&
                        strstr(sent, post ? "POST /start HTTP/1.1\r\n" : "GET /start HTTP/1.1\r\n"),
                    "HTTP startup lost header/body ordering before Est");
            const unsigned writes = request_writes;
            tunnelDownstreamEst(proxy, child);
            tunnelDownstreamEst(proxy, child);
            require(s->child_established && ! s->connect_at && establishments == 1 && request_writes == writes,
                    "late or repeated Est replayed the HTTP request");
            sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            require(lineIsAlive(client) && strstr(received, "\r\n\r\nok"), "HTTP startup response was lost");
            clientClose();
            twfReleaseObservedLine(client);
        }
    }

    resetClient(chain);
    automatic_response  = false;
    delay_establishment = true;
    next->fnInitU       = pauseRequestDuringInit;
    next->fnPayloadU    = childPayload;
    submitClientPressure(true);
    sendBytes(client,
              false,
              "POST http://127.0.0.1:80/start HTTP/1.1\r\nHost: ignored.test\r\nContent-Length: 6\r\n\r\noldnew");
    require(child && ! establishments && ! request_writes && producer_paused[0] && producer_paused[1] &&
                child_pauses == 1,
            "HTTP startup failed to reconcile both directions' Pause before Est");
    submitClientPressure(false);
    require(! producer_paused[1] && ! request_writes, "response Resume released the paused HTTP request");
    submitChildPressure(child, false);
    const char *body = strstr(sent, "\r\n\r\n");
    require(! establishments && body && ! stringCompare(body + 4, "oldnew") && ! producer_paused[0],
            "HTTP request did not resume in order before Est");
    hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    require(s && ! s->child_established && s->connect_at, "pre-Est Resume cleared the connection deadline");
    clientClose();
    twfReleaseObservedLine(client);
    next->fnInitU    = childInit;
    next->fnPayloadU = childPayload;
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "HTTP startup leaked a line");
}

static void inputAccumulatorCases(tunnel_chain_t *chain)
{
    hps_tstate_t  *settings    = tunnelGetState(proxy);
    const uint32_t saved_limit = settings->max_pending;
    settings->max_pending      = 65536;
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        resetClient(chain);
        hps_session_t         *session = ((hps_lstate_t *) lineGetState(client, proxy))->session;
        hps_direction_state_t *dir     = &session->directions[direction];
        buffer_pool_t         *pool    = lineGetBufferPool(client);
        require(hpsAppendInput(session, direction, NULL, 0), "empty initial accumulator append refused");
        sbuf_t *initial = dir->input;
        require(initial && ! sbufIsSplice(initial) && sbufGetLength(initial) == 0 &&
                    sbufGetHeadroom(initial) >= bufferpoolGetLargeBufferPadding(pool),
                "empty initial append skipped ordinary allocation or lost onward padding");

        dir->incoming    = makeInput(client, "prefix!", 0);
        sbuf_t *incoming = dir->incoming;
        require(hpsAppendInput(session, direction, sbufGetRawPtr(incoming), sbufGetLength(incoming)) &&
                    dir->input == initial && sbufGetLength(initial) == 7 &&
                    memoryEqual(sbufGetRawPtr(initial), "prefix!", 7),
                "initial accumulator copy replaced available storage or changed incoming bytes");
        require(dir->incoming == incoming && sbufGetLength(incoming) == 7 &&
                    memoryEqual(sbufGetRawPtr(incoming), "prefix!", 7),
                "accumulator copy consumed or changed its distinct active source");
        hpsDiscardBuffer(session, &dir->incoming);
        require(hpsAppendInput(session, direction, (const unsigned char *) "tail", 4) && dir->input == initial &&
                    sbufGetLength(initial) == 11,
                "accumulator tail reuse replaced storage or published the wrong length");
        sbufShiftRight(initial, 3);
        const size_t shifted_headroom = sbufGetHeadroom(initial);
        require(hpsAppendInput(session, direction, NULL, 0) && dir->input == initial &&
                    sbufGetHeadroom(initial) == shifted_headroom && sbufGetLength(initial) == 8 &&
                    memoryEqual(sbufGetRawPtr(initial), "fix!tail", 8),
                "empty existing append changed shifted cursor, storage or pending bytes");

        /* Force replacement by one actual tail byte, independently of tier
         * rounding. Deferred source storage remains separately owned. */
        const size_t append_length = sbufGetTailroom(initial) + 1;
        dir->deferred              = bufferpoolGetBestFit(pool, append_length, bufferpoolGetLargeBufferPadding(pool));
        sbuf_t *deferred           = dir->deferred;
        sbufSetLength(deferred, append_length);
        for (size_t i = 0; i < append_length; ++i)
            sbufGetMutablePtr(deferred)[i] = (uint8_t) (0x20U + i);
        const uint8_t  *source_data     = sbufGetRawPtr(deferred);
        const uintptr_t initial_address = (uintptr_t) initial;
        require(hpsAppendInput(session, direction, source_data, append_length),
                "accumulator replacement refused bounded deferred input");
        sbuf_t *replacement = dir->input;
        require((uintptr_t) replacement != initial_address && ! sbufIsSplice(replacement) &&
                    sbufGetLength(replacement) == 8 + append_length &&
                    sbufGetHeadroom(replacement) == sbufGetInitialHeadroom(replacement) &&
                    sbufGetHeadroom(replacement) >= bufferpoolGetLargeBufferPadding(pool) &&
                    memoryEqual(sbufGetRawPtr(replacement), "fix!tail", 8),
                "replacement append overwrote the preserved prefix length or lost onward padding");
        require(dir->deferred == deferred && sbufGetRawPtr(deferred) == source_data &&
                    sbufGetLength(deferred) == append_length,
                "replacement retired or consumed its distinct deferred source");
        for (size_t i = 0; i < append_length; ++i)
            require(sbufGetRawPtr(replacement)[8 + i] == (uint8_t) (0x20U + i) &&
                        source_data[i] == (uint8_t) (0x20U + i),
                    "replacement append changed preserved/new byte order or deferred source contents");

        const sbuf_read_view_t before          = sbufGetResidentView(replacement);
        const size_t           before_capacity = sbufGetTotalCapacity(replacement);
        const uint16_t         before_headroom = sbufGetInitialHeadroom(replacement);
        const uint16_t         before_flags    = replacement->flags;
        const size_t           refused_length  = settings->max_pending - hpsPendingBytes(session) + 1;
        dir->incoming = bufferpoolGetBestFit(pool, refused_length, bufferpoolGetLargeBufferPadding(pool));
        incoming      = dir->incoming;
        sbufSetLength(incoming, refused_length);
        memorySet(sbufGetMutablePtr(incoming), 0x6e, refused_length);
        require(! hpsAppendInput(session, direction, sbufGetRawPtr(incoming), refused_length),
                "accumulator accepted input beyond its logical pending budget");
        require(dir->input == replacement && sbufGetRawPtr(replacement) == before.data &&
                    sbufGetLength(replacement) == before.length &&
                    sbufGetTotalCapacity(replacement) == before_capacity &&
                    sbufGetInitialHeadroom(replacement) == before_headroom && replacement->flags == before_flags &&
                    memoryEqual(sbufGetRawPtr(replacement), "fix!tail", 8) && dir->incoming == incoming &&
                    sbufGetLength(incoming) == refused_length,
                "pending-budget refusal replaced or consumed existing input/source storage");
        for (size_t i = 0; i < append_length; ++i)
            require(replacement->data[8 + i] == (uint8_t) (0x20U + i),
                    "pending-budget refusal changed previously accumulated bytes");
        for (size_t i = 0; i < refused_length; ++i)
            require(sbufGetRawPtr(incoming)[i] == 0x6e, "pending-budget refusal changed incoming source bytes");
        require(! child && lineIsAlive(client), "local accumulator operation dispatched or closed a line");
        clientClose();
        twfReleaseObservedLine(client);
    }

    resetClient(chain);
    hps_session_t         *session = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    hps_direction_state_t *up      = &session->directions[kHpsUpstream];
    hps_direction_state_t *down    = &session->directions[kHpsDownstream];
    buffer_pool_t         *pool    = lineGetBufferPool(client);
    up->input                      = makeInput(client, "old", 0);
    sbuf_t **other_slots[]         = {&up->output, &down->input, &down->output};
    uint64_t other_charge          = 0;
    for (size_t i = 0; i < ARRAY_SIZE(other_slots); ++i)
    {
        *other_slots[i] = sbufCreateWithPadding(settings->max_pending, bufferpoolGetLargeBufferPadding(pool));
        sbufSetLength(*other_slots[i], 1);
        sbufWriteUI8(*other_slots[i], 'x');
        other_charge += sbufGetAllocationCharge(*other_slots[i]);
    }
    /* Existing four-buffer charge is legal. Replacing the small input with a
     * P-sized candidate would cross 4P after allocation overhead is included. */
    buffer_pool_fit_t fit;
    require(bufferpoolQueryBestFit(pool, settings->max_pending, bufferpoolGetLargeBufferPadding(pool), &fit) &&
                other_charge + sbufGetAllocationCharge(up->input) <= (uint64_t) settings->max_pending * 4 &&
                other_charge + fit.allocation_charge > (uint64_t) settings->max_pending * 4,
            "accumulator allocation-refusal setup did not straddle the charge budget");
    const size_t append_length = settings->max_pending / 2;
    up->deferred               = bufferpoolGetBestFit(pool, append_length, bufferpoolGetLargeBufferPadding(pool));
    sbuf_t *source             = up->deferred;
    sbufSetLength(source, append_length);
    memorySet(sbufGetMutablePtr(source), 0x3c, append_length);
    sbuf_t                *original        = up->input;
    const sbuf_read_view_t before          = sbufGetResidentView(original);
    const size_t           before_capacity = sbufGetTotalCapacity(original);
    const uint16_t         before_headroom = sbufGetInitialHeadroom(original);
    const uint16_t         before_flags    = original->flags;
    require(append_length <= settings->max_pending - hpsPendingBytes(session) &&
                append_length > sbufGetTailroom(original),
            "allocation-refusal setup did not require replacement within its logical budget");
    require(! hpsAppendInput(session, kHpsUpstream, sbufGetRawPtr(source), append_length),
            "accumulator accepted replacement beyond the allocation-charge budget");
    require(up->input == original && sbufGetRawPtr(original) == before.data &&
                sbufGetLength(original) == before.length && sbufGetTotalCapacity(original) == before_capacity &&
                sbufGetInitialHeadroom(original) == before_headroom && original->flags == before_flags &&
                memoryEqual(sbufGetRawPtr(original), "old", 3) && up->deferred == source &&
                sbufGetLength(source) == append_length && hpsPendingBytes(session) == 6,
            "allocation-charge refusal changed accumulated input or distinct source ownership");
    for (size_t i = 0; i < append_length; ++i)
        require(sbufGetRawPtr(source)[i] == 0x3c, "allocation-charge refusal changed deferred source bytes");
    for (size_t i = 0; i < ARRAY_SIZE(other_slots); ++i)
        require(sbufGetLength(*other_slots[i]) == 1 && sbufReadUI8(*other_slots[i]) == 'x',
                "allocation-charge refusal changed another working buffer");
    clientClose();
    twfReleaseObservedLine(client);
    settings->max_pending = saved_limit;
}

static void childEof(void)
{
    line_t *l = child;
    child     = NULL;
    lineRef(l);
    child_reporting_eof = l;
    tunnelCloseFrom(fallback_opens ? fallback : next, l, NULL);
    settleServer();
    child_reporting_eof = NULL;
    require(! lineCanStartWork(l, fallback_opens ? fallback : next), "EOF did not retire the sender");
    lineUnref(l);
}

static void previousFinishWithChildEof(tunnel_t *t, line_t *l)
{
    require(child != NULL, "client Finish followed outgoing child Finish");
    /* A shared transport closes both streams. Its still-open child branch
     * hands off the remaining response body before reporting EOF. */
    const unsigned writes = client_writes;
    tunnelPrevDownstreamPayload(next, child, makeInput(child, "tail", representation));
    require(client_writes == writes, "detached child delivered a payload to the closing client");
    requestChildEof();
    previousFinish(t, l);
}

static void childFinishAfterClient(tunnel_t *t, line_t *l)
{
    require(! lineIsAlive(client), "child Finish entered before its client owner's Finish returned");
    childFinish(t, l);
}

static void connectChildInit(tunnel_t *t, line_t *l)
{
    childInit(t, l);
    sendBytes(l, true, "banner");
    require(! client_writes && ! request_writes, "CONNECT replied or relayed inside child Init");
}

static void refuseConnectChildInit(tunnel_t *t, line_t *l)
{
    connectChildInit(t, l);
    childEof();
}

static void closeChildOnConnectSuccess(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    previousPayload(t, l, buf);
    require(child && client_writes == 1 && ! request_writes, "CONNECT handed off raw bytes before its success reply");
    requestChildEof();
}

/* The upload pump waits for one feedback boundary. A client can send its last
 * bytes and close before that boundary, for example with TLS close_notify. */
static void finishBehindRawUpload(tunnel_chain_t *chain, const char *opening, unsigned pieces, bool paused)
{
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, opening);
    require(child != NULL, "the raw route did not open its child");
    sent_len = 0;
    sent[0]  = 0;
    /* A producer can deliver what it already read through the Pause. */
    if (paused)
        tunnelPrevDownstreamPause(next, child);
    for (unsigned i = 0; i < pieces; ++i)
        tunnelNextUpstreamPayload(prev, client, makeInput(client, "0123456789", representation));
    clientClose();
    require(sent_len == (size_t) pieces * 10 && closes == 1 && child == NULL,
            "client Finish discarded accepted upload bytes or lost the child's Finish");
    twfReleaseObservedLine(client);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "raw upload leaked a line reference");
}

static void connectAdmissionCases(tunnel_chain_t *chain)
{
    const char *request = "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\nearly";
    const char *success = "HTTP/1.1 200 Connection Established\r\n\r\n";
    next->fnInitU       = connectChildInit;
    for (unsigned timing = 0; timing < 3; ++timing)
    {
        const bool synchronous_est = timing == 1;
        resetClient(chain);
        automatic_response  = false;
        delay_establishment = ! synchronous_est;
        tunnelNextUpstreamPayload(prev, client, makeInput(client, request, representation));
        require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && client_writes >= 1 &&
                    ! strncmp(received, success, stringLength(success)),
                "a later I/O poll could overtake the CONNECT acceptance decision");
        settleServer();
        hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
        require(lineIsAlive(client) && child && s && s->phase == kHpsRelay && s->final_committed &&
                    s->child_established == synchronous_est && (s->connect_at == 0) == synchronous_est,
                "CONNECT success was not independent of the child connection deadline");
        require(! stringCompare(received, "HTTP/1.1 200 Connection Established\r\n\r\nbanner") &&
                    ! stringCompare(sent, "early") && client_writes == 2 && request_writes == 1 &&
                    establishments == (unsigned) synchronous_est,
                "CONNECT success did not precede early raw relay or generated a transport Est");
        if (timing == 2)
        {
            tunnelDownstreamEst(proxy, child);
            tunnelDownstreamEst(proxy, child);
            require(s->child_established && ! s->connect_at && establishments == 1 && client_writes == 2,
                    "late child Est did not clear the deadline or repeated the CONNECT success");
        }
        childEof();
        require(! lineIsAlive(client) && ! child && ! closes && client_writes == 2,
                "CONNECT EOF after handoff emitted an HTTP reply or reflected child Finish");
        twfReleaseObservedLine(client);
    }
    resetClient(chain);
    automatic_response = false;
    next->fnInitU      = refuseConnectChildInit;
    sendBytes(client, false, request);
    next->fnInitU = childInit;
    require(! lineIsAlive(client) && ! child && ! closes && establishments == 1 && ! request_writes &&
                client_writes == 1 && strstr(received, "502 Bad Gateway") && ! strstr(received, "200") &&
                ! strstr(received, "banner"),
            "child Finish during Init did not override synchronous transport Est and data");
    twfReleaseObservedLine(client);

    resetClient(chain);
    automatic_response  = false;
    delay_establishment = true;
    prev->fnPayloadD    = closeChildOnConnectSuccess;
    sendBytes(client, false, request);
    prev->fnPayloadD = previousPayload;
    require(! lineIsAlive(client) && ! child && ! closes && ! establishments && ! request_writes &&
                client_writes == 1 && ! stringCompare(received, success),
            "child EOF during CONNECT success handoff changed the reply or relayed the queued request");
    twfReleaseObservedLine(client);

    resetClient(chain);
    automatic_response  = false;
    delay_establishment = true;
    submitClientPressure(true);
    sendBytes(client, false, request);
    hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    require(lineIsAlive(client) && child && s && s->phase == kHpsConnect && ! s->final_committed &&
                s->directions[kHpsDownstream].output && ! client_writes && ! request_writes,
            "Pause did not retain an uncommitted CONNECT reply");
    sendBytes(child, true, "banner");
    childEof();
    require(lineIsAlive(client) && ! child && ! client_writes && ! request_writes,
            "paused child EOF escaped the response queue");
    submitClientPressure(false);
    require(! lineIsAlive(client) && ! closes && ! establishments && ! request_writes && client_writes == 1 &&
                strstr(received, "502 Bad Gateway") && ! strstr(received, "200") && ! strstr(received, "banner"),
            "child EOF before CONNECT success handoff did not replace the queued reply with 502");
    twfReleaseObservedLine(client);
}

static void fallbackInit(tunnel_t *t, line_t *l)
{
    require(t == fallback, "wrong fallback entry");
    require(! linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "authentication fallback inherited an HTTP read preference");
    ++fallback_opens;
    require(! addresscontextHasPort(lineGetDestinationAddressContext(l)), "failed authority escaped to fallback");
    require(lineGetUserAuthCount(l) == lineGetUserAuthCount(client), "rejected identity escaped to fallback");
    in_fallback_init = true;
    childInit(t, l);
    if (lineIsAlive(l))
    {
        if (init_action == 1 || init_action == 3)
            submitClientPressure(false);
        if (init_action == 2 || init_action == 3)
            submitClientPressure(true);
        if (init_action == 2)
            submitClientPressure(false);
        if (init_action == 6)
        {
            submitChildPressure(l, true);
            submitClientPressure(false);
        }
        if (init_action == 4)
            sendBytes(client, false, "nested-input");
        if (init_action == 5)
        {
            sendBytes(l, true, "raw local reply\r\n");
            lineMarkPeerWriteShutdown(l);
            childEof();
        }
    }
    in_fallback_init = false;
}

static void fallbackStart(tunnel_chain_t *chain)
{
    resetClient(chain);
    automatic_response  = false;
    delay_establishment = true;
}

static tunnel_t *localConfig(const char *json, bool valid);

static void responseOrdering(tunnel_chain_t *chain, const char *request, bool fallback_mode, bool http)
{
    const size_t n    = kHpsDeliveryHeadroomBytes + 32768;
    char        *wire = memoryAllocate(n + 1);
    memorySet(wire, 'x', n);
    wire[n] = 0;
    for (unsigned event = 0; event < 7; ++event)
    {
        resetClient(chain);
        automatic_response  = false;
        delay_establishment = fallback_mode;
        sendBytes(client, false, request);
        if (http)
        {
            char header[128];
            stringNPrintf(header, sizeof(header), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", n + 3);
            sendBytes(child, true, header);
        }
        received_len      = 0;
        nested_payload[1] = true;
        finish_response   = event == 1 || event == 3;
        pause_response    = event == 2 || event == 3;
        if (event == 4)
            nested_bytes = wire + 32768; /* Fits dispatch alone. The active remainder already uses part of D. */
        else if (event == 5)
            close_on = 3;
        else if (event == 6)
            nested_bytes = "";
        sendBytes(child, true, wire);
        if (event == 4 || event == 5)
        {
            require(! lineIsAlive(client) && ! child && closes == 1, "active response overflow/close failed to settle");
            twfReleaseObservedLine(client);
            continue;
        }
        if (event == 2 || event == 3)
        {
            require(lineIsAlive(client) && received_len < n, "Pause lost active response retention");
            submitClientPressure(false);
        }
        size_t extra = event == 6 ? 0 : 3;
        require(received_len == n + extra && ! memoryCompare(received, wire, n) &&
                    ! stringCompare(received + n, extra ? "NEW" : ""),
                "nested response overtook active delivery");
        if (! http && finish_response)
            require(! lineIsAlive(client) && ! child && ! closes, "raw EOF failed to drain active response");
        clientClose();
        twfReleaseObservedLine(client);
    }
    memoryFree(wire);
}

static void requestOrdering(tunnel_chain_t *chain, const char *request, bool fallback_mode)
{
    const size_t n    = kHpsDeliveryHeadroomBytes + 32768;
    char        *wire = memoryAllocate(n + 1);
    memorySet(wire, 'x', n);
    wire[n] = 0;
    resetClient(chain);
    automatic_response  = false;
    delay_establishment = fallback_mode;
    sendBytes(client, false, request);
    sent_len          = 0;
    nested_payload[0] = true;
    sendBytes(client, false, wire);
    require(sent_len == n + 3 && ! memoryCompare(sent, wire, n) && ! stringCompare(sent + n, "NEW"),
            "nested request overtook active delivery");
    clientClose();
    twfReleaseObservedLine(client);
    memoryFree(wire);
}

static void restoreProxy(tunnel_t *saved)
{
    // Both binds inspect the displaced proxy while invalidating the old links.
    tunnelBind(prev, saved);
    tunnelBind(saved, next);
    proxy = saved;
}

static void blockedRelay(tunnel_chain_t *chain)
{
    for (unsigned down = 0; down < 2; ++down)
    {
        resetClient(chain);
        automatic_response = false;
        sendBytes(
            client, false, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n");
        require(child != NULL && received_len, "missing CONNECT relay");
        received_len = sent_len = 0;
        if (down)
            tunnelBlockDownstreamPayload(prev, client);
        else
            tunnelBlockUpstreamPayload(next, child);
        line_t *source = down ? child : client;
        sendBytes(source, down, "A");
        sendBytes(source, down, "B");
        sendBytes(down ? client : child, ! down, "X");
        hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
        require(s && s->directions[down].deferred && ! wloopDeferPending(&s->wake) &&
                    (down ? ! received_len && sent_len == 1 : ! sent_len && received_len == 1),
                "parked relay polled, released its suffix or stalled the return path");
        if (down)
            tunnelUnblockDownstreamPayload(prev, client);
        else
            tunnelUnblockUpstreamPayload(next, child);
        settleServer();
        require((down ? received_len : sent_len) == 2 && ! memoryCompare(down ? received : sent, "AB", 2),
                "relay did not resume in order when its receiver opened");
        clientClose();
        twfReleaseObservedLine(client);
    }
}

static void fallbackCases(tunnel_chain_t *chain)
{
    tunnel_t *saved = proxy;
    proxy           = fallback_proxy;
    tunnelBindDown(proxy, fallback);
    tunnelBind(prev, proxy);
    tunnelBind(proxy, next);
    hps_tstate_t *ts   = tunnelGetState(proxy);
    ts->fallback       = fallback;
    ts->max_pending    = 65536;
    blockedRelay(chain);
    const char *raw    = "POST http://untrusted.invalid:19/a HTTP/1.1\r\nhoST: unchanged\r\n"
                         "pRoXy-Authorization: Basic !!!\r\nConnection: X-Hop\r\nX-Hop:  value \t\r\n"
                         "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n3;x=y\r\nabc\r\n0\r\n\r\npipeline";
    size_t      length = stringLength(raw);
    for (unsigned paused = 0; paused < 2; ++paused)
    {
        finishBehindRawUpload(chain, raw, 1, paused != 0);
        finishBehindRawUpload(chain, raw, 8, paused != 0);
    }
    responseOrdering(chain, raw, true, false);
    responseOrdering(
        chain, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n", false, false);
    responseOrdering(
        chain, "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n", false, true);
    requestOrdering(chain, raw, true);
    requestOrdering(
        chain, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n", false);
    char post[256];
    stringNPrintf(post,
                  sizeof(post),
                  "POST http://a/ HTTP/1.1\r\nHost: a\r\n"
                  "Proxy-Authorization: Basic YWxpY2U6b25l\r\nContent-Length: %u\r\n\r\n",
                  kHpsDeliveryHeadroomBytes + 32768 + 3);
    requestOrdering(chain, post, false);
    for (size_t split = 0; split <= length; ++split)
    {
        fallbackStart(chain);
        char prefix[512];
        memoryCopy(prefix, raw, split);
        prefix[split] = 0;
        sendBytes(client, false, prefix);
        sendBytes(client, false, raw + split);
        require(fallback_opens == 1 && opens == 1 && ! received_len && sent_len == length &&
                    ! memoryCompare(sent, raw, length),
                "split exact replay");
        sendBytes(client, false, "GET http://a/ HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n");
        require(fallback_opens == 1 && opens == 1 && strstr(sent, "http://a/"), "fallback was not permanent");
        sendBytes(child, true, "arbitrary non-HTTP response");
        require(! stringCompare(received, "arbitrary non-HTTP response") && ! establishments, "early raw reply");
        submitClientPressure(true);
        tunnelDownstreamEst(proxy, child);
        tunnelDownstreamEst(proxy, child);
        require(establishments == 1, "paused fallback Est latch");
        clientClose();
        require(closes == 1, "fallback Finish branch");
        twfReleaseObservedLine(client);
    }
    const char *denials[] = {"GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
                             "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Digest a\r\n\r\n",
                             "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic Ym9iOnR3bw==\r\n\r\n",
                             "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\ncoalesced",
                             "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
                             "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcTAIL"};
    for (unsigned i = 0; i < ARRAY_SIZE(denials); ++i)
    {
        fallbackStart(chain);
        sendBytes(client, false, denials[i]);
        require(fallback_opens == 1 && ! received_len && ! stringCompare(sent, denials[i]), "auth denial replay");
        clientClose();
        twfReleaseObservedLine(client);
    }
    /* Current receiver permission wins, regardless of when selection/Init occurs. */
    for (unsigned action = 0; action <= 3; ++action)
        for (unsigned before = 0; before <= 2; ++before)
        {
            fallbackStart(chain);
            if (before)
                submitClientPressure(true);
            if (before == 2)
                submitClientPressure(false);
            init_action = action;
            sendBytes(client, false, raw);
            bool want = action == 3 || (action == 0 && before == 1);
            require(producer_paused[1] == want && child_pauses == (unsigned) want, "stale or lost Init pressure");
            sendBytes(child, true, "reply");
            require(received_len == (want ? 0 : 5), "receiver permission ignored");
            childEof();
            if (want)
            {
                require(lineIsAlive(client), "paused EOF discarded reply");
                submitClientPressure(false);
            }
            require(! lineIsAlive(client) && ! stringCompare(received, "reply") && ! closes, "EOF reply settlement");
            twfReleaseObservedLine(client);
        }
    for (unsigned paused = 0; paused < 2; ++paused)
    {
        fallbackStart(chain);
        if (paused)
            submitClientPressure(true);
        init_action = 5;
        sendBytes(client, false, raw);
        require(! sent_len && ! closes && ! establishments, "Init EOF reflected or emitted replay/Est");
        if (paused)
        {
            require(lineIsAlive(client) && ! received_len, "Init EOF lost paused output");
            require(lineHasPeerWriteShutdown(client),
                    "paused client lost the fallback child's confirmed write shutdown");
            submitClientPressure(false);
        }
        require(! lineIsAlive(client) && ! stringCompare(received, "raw local reply\r\n"), "Init reply disappeared");
        twfReleaseObservedLine(client);
    }
    /* Larger than D: the outer Payload owns a suffix when parsing selects fallback. */
    fallbackStart(chain);
    init_action       = 4;
    size_t big_length = kHpsDeliveryHeadroomBytes + 32768;
    char  *big        = memoryAllocate(big_length + 1);
    memoryCopy(big, raw, length);
    memorySet(big + length, 'x', big_length - length);
    big[big_length] = 0;
    sendBytes(client, false, big);
    require(lineIsAlive(client) && sent_len == big_length + 12 && ! memoryCompare(sent, big, big_length) &&
                ! stringCompare(sent + big_length, "nested-input"),
            "outer remainder overtaken by Init reentry");
    memoryFree(big);
    clientClose();
    twfReleaseObservedLine(client);

    fallbackStart(chain);
    init_action = 6;
    sendBytes(client, false, raw);
    require(! sent_len && producer_paused[0], "independent request pressure was released");
    submitChildPressure(child, false);
    require(sent_len == length && ! stringCompare(sent, raw) && ! producer_paused[0], "paused replay lost");
    clientClose();
    twfReleaseObservedLine(client);

    /* First handoff at the full P+D boundary remains charged, including the header. */
    fallbackStart(chain);
    init_action            = 6;
    size_t boundary_length = kHpsDeliveryHeadroomBytes + ts->max_pending;
    char  *boundary        = memoryAllocate(boundary_length + 2);
    memoryCopy(boundary, raw, length);
    memorySet(boundary + length, 'x', boundary_length - length);
    boundary[boundary_length] = 0;
    sendBytes(client, false, boundary);
    require(lineIsAlive(client) && child && ! sent_len, "P+D fallback admission failed");
    sendBytes(child, true, "raw reply while request is paused");
    require(! stringCompare(received, "raw reply while request is paused") && ! producer_paused[1],
            "full request budget blocked unpaused response");
    received_len = 0;
    submitChildPressure(child, false);
    require(sent_len == boundary_length && ! memoryCompare(sent, boundary, boundary_length), "P+D replay bytes");
    boundary[boundary_length]     = 'x';
    boundary[boundary_length + 1] = 0;
    sendBytes(client, false, boundary);
    require(! lineIsAlive(client) && ! received_len, "raw overflow invented HTTP error");
    memoryFree(boundary);
    twfReleaseObservedLine(client);

    const char *valid = "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n";
    resetClient(chain);
    sendBytes(client, false, valid);
    sendBytes(client, false, denials[0]);
    require(! lineIsAlive(client) && ! fallback_opens && opens == 1 && strstr(received, "407"),
            "later failure fell back");
    twfReleaseObservedLine(client);
    resetClient(chain);
    ts->auth_mode = kHpsAuthNone;
    sendBytes(client, false, denials[0]);
    require(opens == 1 && ! fallback_opens && strstr(received, "200"), "no-auth fallback was active");
    clientClose();
    twfReleaseObservedLine(client);
    ts->auth_mode = kHpsAuthLocal;
    resetClient(chain);
    submitClientPressure(true);
    sendBytes(client,
              false,
              "OPTIONS * HTTP/1.1\r\nHost: a\r\n"
              "Proxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n");
    hps_session_t *options_session = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    require(options_session && options_session->protected_committed && ! opens, "OPTIONS commitment");
    submitClientPressure(false);
    require(! lineIsAlive(client) && ! fallback_opens && strstr(received, "200"), "OPTIONS local response");
    twfReleaseObservedLine(client);
    resetClient(chain);
    automatic_response = false;
    sendBytes(client,
              false,
              "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n"
              "Proxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n");
    sendBytes(client, false, denials[0]);
    require(opens == 1 && ! fallback_opens && ! stringCompare(sent, denials[0]), "CONNECT commitment");
    clientClose();
    twfReleaseObservedLine(client);
    const char *malformed[] = {
        "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: x\r\nProxy-Authorization: y\r\n\r\n",
        "GET http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "TRACE http://a/ HTTP/1.1\r\nHost: a\r\n\r\n"};
    for (unsigned i = 0; i < ARRAY_SIZE(malformed); ++i)
    {
        fallbackStart(chain);
        sendBytes(client, false, malformed[i]);
        require(! lineIsAlive(client) && ! opens && ! fallback_opens && received_len, "malformed input fell back");
        twfReleaseObservedLine(client);
    }
    fallbackStart(chain);
    for (unsigned i = 0; i < kLineMaxUsers; ++i)
        lineAddAuthenticatedCredentials(client, "inherited", "value");
    sendBytes(client, false, valid);
    require(! lineIsAlive(client) && ! opens && strstr(received, "503"), "post-auth local failure fell back");
    twfReleaseObservedLine(client);
    for (unsigned event = 1; event <= 8; ++event)
    {
        fallbackStart(chain);
        close_on = event;
        if (event == 6 || event == 7)
            submitClientPressure(true);
        sendBytes(client, false, raw);
        if (event == 2)
            tunnelDownstreamEst(proxy, child);
        else if (event == 3)
            sendBytes(child, true, "reply");
        else if (event == 4 || event == 5)
        {
            submitChildPressure(child, true);
            if (event == 5)
                submitChildPressure(child, false);
        }
        else if (event == 7)
            submitClientPressure(false);
        require(! lineIsAlive(client) && ! child && closes == 1, "fallback callback close lifetime");
        twfReleaseObservedLine(client);
    }
    for (unsigned idle = 0; idle < 2; ++idle)
    {
        fallbackStart(chain);
        sendBytes(client, false, raw);
        hps_session_t *session = ((hps_lstate_t *) lineGetState(client, proxy))->session;
        require(! session->directions[kHpsUpstream].header_at && ! session->directions[kHpsDownstream].header_at,
                "fallback retained HTTP deadline");
        wloop_t *loop = getWorkerLoop(lineGetWID(client));
        if (idle)
        {
            tunnelDownstreamEst(proxy, child);
            loop->cur_hrtime = (session->progress_at + ts->idle_timeout) * 1000;
        }
        else
            loop->cur_hrtime = (session->connect_at + ts->connect_timeout) * 1000;
        session->timer->cb((wevent_t *) session->timer);
        require(! lineIsAlive(client) && ! child && ! received_len && closes == 1, "raw timeout settlement");
        twfReleaseObservedLine(client);
        wloopUpdateTime(loop);
    }
    fallbackStart(chain);
    sendBytes(client, false, raw);
    submitClientPressure(true);
    sendBytes(child, true, "pending");
    httpproxyserverTunnelOnWorkerStop(proxy, 0, NULL);
    require(! child && lineIsAlive(client) && ! ts->workers[0].timers, "fallback worker inventory");
    sendBytes(client, false, raw);
    require(opens == 1, "quiescent fallback reopened");
    clientClose();
    twfReleaseObservedLine(client);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "fallback line leak");
    restoreProxy(saved);
}

static void pipelinePressure(tunnel_chain_t *chain, const char *get)
{
    hps_tstate_t *ts    = tunnelGetState(proxy);
    uint32_t      saved = ts->max_pending;
    ts->max_pending     = 65536;
    resetClient(chain);
    automatic_response = false;
    char pipeline[51000];
    int  prefix = stringNPrintf(pipeline,
                               sizeof(pipeline),
                               "%sPOST http://127.0.0.1:80/second HTTP/1.1\r\nHost: a\r\nContent-Length: 50000\r\n\r\n",
                               get);
    memorySet(pipeline + prefix, 'p', 50000);
    pipeline[prefix + 50000] = 0;
    sendBytes(client, false, pipeline); /* One already admitted callback may cross the high watermark. */
    require(producer_paused[0] && ! strstr(sent, "POST"), "R1 pipeline admission or sequencing");
    require(! producer_paused[1], "R1 queued request paused current response producer");
    char response[100100];
    int  header = stringNPrintf(response, sizeof(response), "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
    memorySet(response + header, 'r', 100000);
    response[header + 100000] = 0;
    sendBytes(child, true, response); /* Several capacity-limited slices in one permitted callback. */
    require(lineIsAlive(client) && received_len == (size_t) header + stringLength("Via: 1.1 WaterWall\r\n") + 100000,
            "R1 large response did not stream"); /* rewrite appends Via: 1.1 WaterWall */
    require(opens == 1 && strstr(sent, "POST /second HTTP/1.1") && ! producer_paused[0], "R1 pipeline did not resume");
    const char *post = strstr(sent, "POST /second");
    const char *body = strstr(post, "\r\n\r\n") + 4;
    require(stringLength(body) == 50000 && strspn(body, "p") == 50000, "R1 POST bytes changed or replayed");
    require(! producer_paused[1], "R1 response producer remained paused");
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    require(strstr(received + received_len - 4, "ok") != NULL, "R1 second response missing");
    clientClose();
    twfReleaseObservedLine(client);

    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, get);
    submitClientPressure(true);
    const size_t overflow_length = UINT64_C(2) * 1024 * 1024 + 1;
    char        *overflow        = memoryAllocate(overflow_length + 1);
    memorySet(overflow, 'x', overflow_length);
    overflow[overflow_length] = 0;
    sendBytes(client, false, overflow); /* True overflow of the fixed delivery allowance. */
    memoryFree(overflow);
    submitClientPressure(false);
    require(! lineIsAlive(client) && child == NULL, "R1 real overflow did not settle");
    twfReleaseObservedLine(client);
    ts->max_pending = saved;
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "R1 line leak");
}

static void responseEof(tunnel_chain_t *chain, const char *get)
{
    const char *truncated[] = {"HTTP/1.1 20",
                               "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n",
                               "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na",
                               "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r",
                               "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: partial",
                               "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx"};
    for (size_t i = 0; i < ARRAY_SIZE(truncated); ++i)
    {
        resetClient(chain);
        automatic_response = false;
        sendBytes(client, false, get);
        sendBytes(child, true, truncated[i]);
        size_t before = received_len;
        childEof();
        require(! lineIsAlive(client), "R3 truncation did not settle directly at EOF");
        require(i < 2 ? strstr(received, "502 Bad Gateway") != NULL : received_len == before,
                "R3 wrong commitment handling");
        require(closes == 0, "R3 reflected Finish toward child");
        twfReleaseObservedLine(client);
    }
    const char *complete[] = {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                              "HTTP/1.1 200 OK\r\n\r\nok"};
    for (size_t i = 0; i < ARRAY_SIZE(complete); ++i)
    {
        resetClient(chain);
        automatic_response = false;
        sendBytes(client, false, get);
        /* EOF must preserve already in-flight input retained behind a blocked consumer. */
        submitClientPressure(true);
        sendBytes(child, true, complete[i]); /* already in-flight input */
        childEof();
        require(lineIsAlive(client) && received_len == 0, "R3 discarded paused complete response at EOF");
        submitClientPressure(false);
        require(strstr(received, i == 1 ? "2\r\nok\r\n0\r\n\r\n" : "\r\n\r\nok") != NULL && ! strstr(received, "502"),
                "R3 valid retained response lost on Resume");
        if (i < 2)
        {
            require(lineIsAlive(client), "R3 complete persistent response killed client");
            sendBytes(client, false, get);
            require(opens == 2, "R3 complete EOF prevented replacement");
            clientClose();
        }
        else
            require(! lineIsAlive(client), "R3 close-delimited response did not close");
        twfReleaseObservedLine(client);
    }

    /* A client can close while receiving the error generated by child EOF. */
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, get);
    close_on = 3;
    childEof();
    require(! lineIsAlive(client) && client_writes == 1 && strstr(received, "502 Bad Gateway") && closes == 0,
            "client close during child EOF returned to the retired child");
    twfReleaseObservedLine(client);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "R3 line leak");
}

static void localCloseOrder(tunnel_chain_t *chain, const char *get)
{
    for (unsigned child_eof = 0; child_eof < 2; ++child_eof)
    {
        resetClient(chain);
        automatic_response = false;
        prev->fnFinishD    = child_eof ? previousFinishWithChildEof : previousFinish;
        next->fnFinishU    = childFinishAfterClient;
        sendBytes(client, false, get);
        line_t *owned = child;
        lineRef(owned);
        if (child_eof)
        {
            sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nok");
            hps_session_t *s    = ((hps_lstate_t *) lineGetState(client, proxy))->session;
            wloop_t       *loop = getWorkerLoop(lineGetWID(client));
            loop->cur_hrtime    = (s->progress_at + hpsSettings(s)->idle_timeout) * 1000;
            s->timer->cb((wevent_t *) s->timer);
            wloopUpdateTime(loop);
        }
        else
            sendBytes(child, true, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
        require(! lineIsAlive(client) && ! lineIsAlive(owned) && closes == 1 - child_eof,
                "local close did not settle each open direction once");
        require(strstr(received, "\r\n\r\nok") != NULL, "local close lost the accepted response");
        lineUnref(owned);
        twfReleaseObservedLine(client);
        require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "local close leaked a line");
    }
    prev->fnFinishD = previousFinish;
    next->fnFinishU = childFinish;
}

static tunnel_t *localConfig(const char *json, bool valid)
{
    node_t node = {.type               = (char *) "HttpProxyServer",
                   .next               = (char *) "out",
                   .hash_next          = 1,
                   .node_settings_json = cJSON_Parse(json)};
    require(node.node_settings_json != NULL, "test JSON");
    tunnel_t *t = httpproxyserverTunnelCreate(&node);
    require((t != NULL) == valid, "L1 local configuration acceptance");
    cJSON_Delete(node.node_settings_json);
    if (t)
    {
        t->node          = NULL; /* No runtime callback below needs the temporary configuration node. */
        hps_tstate_t *ts = tunnelGetState(t);
        require(ts->auth_mode == kHpsAuthLocal && ! ts->controller && ! ts->auth_node && ! ts->auth,
                "L4 local configuration created tracked topology");
        httpproxyserverTunnelOnPrepair(t);
    }
    return t;
}

static void localConfiguration(void)
{
    const char *bad[] = {
        "{}",
        "{\"users\":null}",
        "{\"users\":[]}",
        "{\"users\":{}}",
        "{\"users\":true}",
        "{\"no-auth\":true,\"users\":null}",
        "{\"users\":[],\"auth-client-node-name\":null}",
        "{\"users\":[null]}",
        "{\"users\":[\"u:p\"]}",
        "{\"users\":[{}]}",
        "{\"users\":[{\"username\":\"u\"}]}",
        "{\"users\":[{\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":1,\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":null}]}",
        "{\"users\":[{\"username\":\"\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"\"}]}",
        "{\"users\":[{\"username\":\"u:p\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\\n\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\\u007f\"}]}",
        "{\"users\":[{\"username\":\"u\",\"username\":\"v\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"password\":\"q\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"limit\":0}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"enabled\":true}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"expire-at-ms\":0}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\"},{\"username\":\"u\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\"},{}]}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
        localConfig(bad[i], false);
    tunnel_t     *t  = localConfig("{\"no-auth\":false,\"users\":[{\"username\":\"u\",\"password\":\"p:q\"},"
                                   "{\"username\":\"u\",\"password\":\"p\"},{\"username\":\"v\",\"password\":\"p\"}]}",
                              true);
    hps_tstate_t *ts = tunnelGetState(t);
    require(ts->user_count == 3 && ! stringCompare(ts->users[0].password, "p:q"), "L1 owned credential copy");
    httpproxyserverTunnelDestroy(t, NULL);
    char component[257], json[1024];
    memorySet(component, 'x', 255);
    component[255] = 0;
    stringNPrintf(json, sizeof(json), "{\"users\":[{\"username\":\"%s\",\"password\":\"%s\"}]}", component, component);
    t = localConfig(json, true);
    httpproxyserverTunnelDestroy(t, NULL);
    component[255] = 'x';
    component[256] = 0;
    stringNPrintf(json, sizeof(json), "{\"users\":[{\"username\":\"%s\",\"password\":\"p\"}]}", component);
    localConfig(json, false);
    stringNPrintf(json, sizeof(json), "{\"users\":[{\"username\":\"u\",\"password\":\"%s\"}]}", component);
    localConfig(json, false);
}

static void localAuthentication(tunnel_chain_t *chain)
{
    tunnel_t *saved = proxy;
    proxy           = local_proxy;
    tunnelBind(prev, proxy);
    tunnelBind(proxy, next);
    const char *alice = "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic "
                        "YWxpY2U6b25l\r\nAuthorization: Bearer origin\r\n\r\n";
    const char *bob =
        "GET http://127.0.0.1:80/b HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic Ym9iOnR3bw==\r\n\r\n";
    resetClient(chain);
    user_handle_t inherited = {.generation = 1, .user_id = 42};
    lineAddUser(client, &inherited, "inherited", "value");
    for (unsigned i = 0; i < 8; ++i)
        sendBytes(client, false, alice);
    require(opens == 1 && lineGetUserAuthCount(child) == 2 && lineGetUserAuthCount(client) == 1,
            "L3 local reuse or marker growth");
    require(lineGetUserAuthAt(child, 0)->has_handle && ! lineGetUserAuthAt(child, 1)->has_handle &&
                lineHasAuthenticatedCredentials(child, "alice", "one") &&
                lineHasAuthenticatedCredentials(child, "inherited", "value"),
            "L4 credentials-only marker/inheritance");
    require(! strstr(sent, "Proxy-Authorization") && strstr(sent, "Authorization: Bearer origin"),
            "L2 header stripping");
    sendBytes(client, false, bob);
    require(opens == 2 && closes == 1 && lineHasAuthenticatedCredentials(child, "bob", "two"),
            "L3 pair switch metadata");
    sendBytes(client, false, "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: a\r\n\r\n");
    require(! lineIsAlive(client) && opens == 2 && strstr(received, "407"), "L3 missing reauthentication");
    twfReleaseObservedLine(client);
    resetClient(chain);
    for (unsigned i = 0; i < kLineMaxUsers; ++i)
        lineAddUser(client, &inherited, NULL, NULL);
    sendBytes(client, false, alice);
    require(! lineIsAlive(client) && opens == 0 && strstr(received, "503"), "L4 local marker capacity");
    twfReleaseObservedLine(client);
    for (unsigned event = 1; event <= 5; ++event)
    {
        resetClient(chain);
        close_on = event;
        sendBytes(client, false, alice);
        if (event >= 4)
        {
            submitChildPressure(child, true);
            if (event == 5)
                submitChildPressure(child, false);
        }
        require(! lineIsAlive(client) && child == NULL && closes == 1, "L5 local reentrant settlement");
        twfReleaseObservedLine(client);
    }
    resetClient(chain);
    sendBytes(client, false, alice);
    httpproxyserverTunnelOnWorkerQuiesce(proxy, 0, NULL);
    httpproxyserverTunnelOnWorkerStop(proxy, 0, NULL);
    require(child == NULL && lineIsAlive(client), "L5 local child drain");
    clientClose();
    twfReleaseObservedLine(client);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "L5 local reference leak");
    restoreProxy(saved);
}

static void requireRetainedBounds(hps_session_t *session)
{
    buffer_pool_t *pool    = lineGetBufferPool(session->client);
    const uint64_t p       = ((hps_tstate_t *) tunnelGetState(proxy))->max_pending;
    const uint64_t d       = UINT64_C(2) * 1024 * 1024;
    uint64_t       working = 0, charge = 0, total = 0;
    size_t         remainder_capacity;
    require(sbufTryComputeCapacity(max((uint64_t) bufferpoolGetSmallBufferSize(pool), 2 * d),
                                   max(bufferpoolGetSmallBufferPadding(pool), bufferpoolGetLargeBufferPadding(pool)),
                                   &remainder_capacity),
            "test remainder bound geometry");
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        const hps_direction_state_t *dir       = &session->directions[direction];
        sbuf_t                      *buffers[] = {dir->input, dir->output};
        for (unsigned i = 0; i < 2; ++i)
            if (buffers[i])
            {
                working += sbufGetLength(buffers[i]);
                charge += sbufGetTotalCapacity(buffers[i]) + sizeof(sbuf_t) + kSbufAllocationAlignment;
            }
        if (dir->deferred)
        {
            require(sbufGetLength(dir->deferred) <= d, "remainder exceeded logical allowance");
            require(sbufGetTotalCapacity(dir->deferred) <= remainder_capacity,
                    "remainder exceeded allocation allowance");
            total += sbufGetLength(dir->deferred);
        }
    }
    require(working <= p && charge <= 4 * p && total + working <= p + 2 * d, "retained budgets exceeded");
}

static void largeDeliveries(tunnel_chain_t *chain, bool delayed, bool close_retained)
{
    resetClient(chain);
    automatic_response  = false;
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
    memorySet(text + prefix, 'q', n);
    text[prefix + n] = 0;
    sendBytes(client, false, text);
    hps_session_t *session = ((hps_lstate_t *) lineGetState(client, proxy))->session;
    require(lineIsAlive(client) && session && session->directions[kHpsUpstream].deferred,
            "large request lost its deferred remainder");
    requireRetainedBounds(session);
    require(producer_paused[0] && ! strstr(received, "503"), "large request did not use bounded headroom");
    if (close_retained)
    {
        clientClose();
        twfReleaseObservedLine(client);
        memoryFree(text);
        return;
    }
    submitChildPressure(child, false);
    const char *body = strstr(sent, "\r\n\r\n");
    require(body && strlen(body + 4) == n && strspn(body + 4, "q") == n, "large request bytes changed");
    if (delayed)
    {
        require(! establishments, "large HTTP request required Est to drain after Resume");
        tunnelDownstreamEst(proxy, child);
    }
    prefix = stringNPrintf(text, n + 6000, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", n);
    memorySet(text + prefix, 'r', n);
    text[prefix + n] = 0;
    pause_response   = true;
    sendBytes(child, true, text);
    require(session->directions[kHpsDownstream].deferred && producer_paused[1],
            "large response lost its deferred remainder");
    requireRetainedBounds(session);
    submitClientPressure(false);
    body = strstr(received, "\r\n\r\n");
    require(body && strlen(body + 4) == n && strspn(body + 4, "r") == n, "large response bytes changed");
    require(! session->directions[kHpsUpstream].deferred && ! session->directions[kHpsDownstream].deferred,
            "large delivery failed to drain");
    clientClose();
    twfReleaseObservedLine(client);
    memoryFree(text);
}

static void restoreCachedClock(void *userdata)
{
    getWorkerLoop(0)->cur_hrtime = *(const uint64_t *) userdata;
}

static void cachedTimeoutClock(tunnel_chain_t *chain, const char *get)
{
    wloop_t       *loop     = getWorkerLoop(0);
    hps_tstate_t  *ts       = tunnelGetState(proxy);
    const uint64_t start_ms = UINT64_C(5000000000); /* Exercise more than 32 bits. */
    for (unsigned mode = 0; mode < 6; ++mode)
    {
        loop->cur_hrtime = start_ms * 1000 + 789;
        resetClient(chain);
        hps_session_t *s = ((hps_lstate_t *) lineGetState(client, proxy))->session;
        require(s->progress_at == start_ms, "Init sampled a fresh clock instead of the cached loop clock");
        /* Adding the session timer refreshes the real loop clock. Subsequent
         * callbacks below use a controlled cached timestamp, without sleeping. */
        loop->cur_hrtime   = start_ms * 1000 + 789;
        automatic_response = false;
        /* wloopProcessEvents refreshes the clock before deferred work.
         * Establish the same controlled time just before the startup pump. */
        wloop_deferred_t clock  = {0};
        uint64_t         sample = loop->cur_hrtime;
        if (mode != 0 && mode != 3)
            require(wloopDefer(loop, &clock, restoreCachedClock, &sample), "clock wake refused");
        uint32_t duration  = ts->idle_timeout;
        if (mode == 0)
        {
            sendBytes(client, false, "GET http://a/ HTTP/1.1\r\nHost:");
            require(s->directions[kHpsUpstream].header_at == start_ms, "request header used a different clock");
            duration = ts->header_timeout;
        }
        else if (mode == 1)
        {
            delay_establishment = true;
            sendBytes(client, false, get);
            require(s->connect_at == start_ms, "child connection used a different clock");
            duration = ts->connect_timeout;
        }
        else if (mode == 2)
        {
            sendBytes(client, false, get);
            sendBytes(child, true, "HTTP/1.1 200");
            require(! s->connect_at && s->directions[kHpsDownstream].header_at == start_ms,
                    "response header used a different clock");
            duration = ts->header_timeout;
        }
        else if (mode >= 4)
        {
            delay_establishment = mode == 5;
            sendBytes(client, false, "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n");
            require(child && s->final_committed && s->child_established == (mode == 4) &&
                        establishments == (unsigned) (mode == 4) && client_writes == 1,
                    "CONNECT success did not precede its deadline regardless of transport Est");
            if (mode == 5)
            {
                require(s->connect_at == start_ms, "early CONNECT success removed the child connect deadline");
                duration = ts->connect_timeout;
            }
        }
        require(! wloopDeferPending(&clock) && s->progress_at == start_ms, "payload or Est sampled a fresh clock");
        loop->cur_hrtime = (start_ms + duration - 1) * 1000 + 999;
        if (mode == 4)
        {
            tunnelDownstreamEst(proxy, child);
            require(s->progress_at == start_ms, "repeated child Est extended the idle deadline");
            require(establishments == 1 && client_writes == 1, "repeated child Est repeated CONNECT success");
        }
        for (unsigned backwards = 0; backwards < 2; ++backwards)
        {
            loop->cur_time_ms = backwards ? start_ms - 3600000 : start_ms + 3600000;
            s->timer->cb((wevent_t *) s->timer);
            require(lineIsAlive(client), "wall-clock adjustment or rounding expired an early deadline");
        }
        loop->cur_hrtime = (start_ms + duration) * 1000;
        s->timer->cb((wevent_t *) s->timer);
        require(! lineIsAlive(client) && ! child, "cached monotonic deadline did not expire");
        require(mode >= 4   ? client_writes == 1 && closes == 1
                : mode == 3 ? ! received_len
                            : strstr(received, mode == 0 ? "408" : "504") != NULL,
                "cached deadline changed HTTP timeout behavior");
        twfReleaseObservedLine(client);
        wloopUpdateTime(loop);
    }
}

static void httpBodyCases(tunnel_chain_t *chain)
{
    for (unsigned http10 = 0; http10 < 2; ++http10)
    {
        resetClient(chain);
        automatic_response = false;
        sendBytes(client,
                  false,
                  http10 ? "GET http://a/ HTTP/1.0\r\nHost: a\r\n\r\n"
                         : "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
                           "Trailer: X-End\r\n\r\n3;x=y\r\nabc\r\n0\r\nX-End: yes\r\n\r\n");
        if (! http10)
            require(strstr(sent, "3;x=y\r\nabc\r\n0\r\nX-End: yes\r\n\r\n") != NULL,
                    "materialized chunked upload/trailer");
        sendBytes(child,
                  true,
                  "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n"
                  "Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n"
                  "3\r\nxyz\r\n0\r\nX-End: yes\r\n\r\n");
        require(! splice_writes[0] && ! splice_writes[1], "HTTP body escaped as splice");
        if (http10)
            require(! lineIsAlive(client) && ! strstr(received, "103") && ! strstr(received, "Transfer-Encoding") &&
                        strstr(received, "\r\n\r\nxyz") != NULL && ! strstr(received, "X-End"),
                    "HTTP/1.0 dechunking/informational/trailer policy");
        else
            require(strstr(received, "103 Early Hints") && strstr(received, "3\r\nxyz\r\n0\r\nX-End: yes\r\n\r\n"),
                    "chunked response/trailer policy");
        clientClose();
        twfReleaseObservedLine(client);
    }
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nfirst");
    submitChildPressure(child, true);
    sendBytes(client, false, "held-upload");
    sendBytes(child, true, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\nstop");
    require(! lineIsAlive(client) && ! child && ! strstr(sent, "held-upload") && strstr(received, "\r\n\r\nstop"),
            "early response did not cancel materialized upload");
    twfReleaseObservedLine(client);
}

#ifdef HPS_TRAILER_ALLOC_TEST
static void finishTrailerTracking(void)
{
    clientClose();
    require(! observed_session->directions[0].trailer && ! observed_session->directions[1].trailer &&
                trailer_frees == trailer_allocations,
            "trailer owners survived session cleanup");
    track_trailers = false;
    hpsRelease(observed_session);
    observed_session = NULL;
    twfReleaseObservedLine(client);
}
static void trailerOwnerCases(tunnel_chain_t *chain)
{
    require(sizeof(hps_session_t) < 2000, "base session still embeds two parsed headers");
    const char *requests[] = {"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n",
                              "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
                              "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\na",
                              "HEAD http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
                              "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n"};
    for (unsigned i = 0; i < ARRAY_SIZE(requests); ++i)
    {
        resetClient(chain);
        automatic_response = false;
        startTrailerTracking();
        sendBytes(client, false, requests[i]);
        if (i)
            sendBytes(child,
                      true,
                      i == 3   ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                      : i == 4 ? "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"
                               : "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz");
        require(trailer_allocations == 0, "non-chunked effective body allocated trailer ownership");
        finishTrailerTracking();
    }
    hps_tstate_t *ts = tunnelGetState(proxy);
    ts->auth_mode    = kHpsAuthLocal;
    ts->fallback     = fallback;
    fallbackStart(chain);
    startTrailerTracking();
    sendBytes(client, false, "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic !!!\r\n\r\n");
    require(fallback_opens == 1 && trailer_allocations == 0, "fallback allocated trailer context");
    finishTrailerTracking();
    ts->auth_mode = kHpsAuthNone;
    ts->fallback  = NULL;

    const char *chunk_request  = "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
                                 "Connection: X-No\r\nTrailer: X-End\r\n\r\n1\r\na\r\n";
    const char *chunk_response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: X-No\r\n\r\n";
    resetClient(chain);
    automatic_response = false;
    startTrailerTracking();
    sendBytes(client, false, chunk_request);
    require(trailer_allocations == 1 && observed_session->directions[0].trailer, "chunked request lacks its owner");
    sendBytes(child, true, "HTTP/1.1 103 Early Hints\r\n\r\n");
    sendBytes(client, false, "0\r\nX-End: yes\r\n");
    require(observed_session->directions[0].trailer && trailer_frees == 0, "fragmented trailer lost context");
    sendBytes(client, false, "\r\n");
    require(! observed_session->directions[0].trailer && trailer_frees == 1, "completed request retained owner");
    sendBytes(child, true, chunk_response);
    require(trailer_allocations == 2 && observed_session->directions[1].trailer, "chunked response lacks its owner");
    sendBytes(child, true, "1\r\nz\r\n0\r\nX-End: yes\r\n");
    require(observed_session->directions[1].trailer, "fragmented response trailer lost context");
    sendBytes(child, true, "\r\n");
    require(trailer_frees == 2 && observed_session->phase == kHpsRequest, "completed exchange retained owner");
    sendBytes(client, false, requests[1]);
    sendBytes(child, true, "HTTP/1.1 204 No Content\r\n\r\n");
    require(opens == 1 && trailer_allocations == 2, "sequential reuse retained or allocated trailer context");
    finishTrailerTracking();

    /* A final response cancels an unfinished upload, even when both sides use chunked framing. */
    resetClient(chain);
    automatic_response = false;
    startTrailerTracking();
    sendBytes(client, false, chunk_request);
    sendBytes(child, true, chunk_response);
    require(observed_session->upload_stopped && ! observed_session->directions[0].trailer &&
                observed_session->directions[1].trailer && trailer_allocations == 2 && trailer_frees == 1,
            "early final response retained canceled upload context or lost response context");
    sendBytes(child, true, "0\r\n\r\n");
    require(! lineIsAlive(client) && trailer_frees == 2, "early final completion leaked context");
    finishTrailerTracking();

    for (unsigned down = 0; down < 2; ++down)
        for (unsigned nominated = 0; nominated < 2; ++nominated)
        {
            resetClient(chain);
            automatic_response = false;
            startTrailerTracking();
            sendBytes(client, false, down ? requests[1] : chunk_request);
            if (down)
                sendBytes(child, true, chunk_response);
            else
                submitClientPressure(true);
            sendBytes(
                down ? child : client, down, nominated ? "0\r\nX-No: bad\r\n\r\n" : "0\r\nContent-Type: bad\r\n\r\n");
            require(! observed_session->directions[down].trailer && trailer_frees == trailer_allocations,
                    "forbidden trailer error retained context");
            if (! down)
                submitClientPressure(false);
            require(! lineIsAlive(client), "forbidden trailer was accepted");
            finishTrailerTracking();
        }
    resetClient(chain);
    automatic_response = false;
    startTrailerTracking();
    sendBytes(client, false, requests[1]);
    close_on = 9;
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n\r\n");
    require(! lineIsAlive(client) && ! observed_session->directions[1].output,
            "error handling queued output after child Finish closed the client");
    finishTrailerTracking();

    const unsigned close_events[] = {1, 8, 3};
    for (unsigned i = 0; i < ARRAY_SIZE(close_events); ++i)
    {
        resetClient(chain);
        automatic_response = false;
        startTrailerTracking();
        if (i == 2)
            sendBytes(client, false, requests[1]);
        close_on = close_events[i];
        sendBytes(i == 2 ? child : client, i == 2, i == 2 ? chunk_response : chunk_request);
        require(! lineIsAlive(client) && trailer_allocations == 1 && trailer_frees == 1,
                "callback close did not settle the trailer owner exactly once");
        finishTrailerTracking();
    }
    printf("Trailer storage: session=%zu direction=%zu optional-owner=%zu; non-chunked=0, chunked=1 "
           "allocation/direction\n",
           sizeof(hps_session_t),
           sizeof(hps_direction_state_t),
           sizeof(hps_trailer_owner_t));
}
#endif

static void readPreferenceCases(tunnel_chain_t *chain)
{
    const unsigned saved_representation = representation;
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n");
    require(! child && ! linePrefersOrdinaryReadUpstream(client), "partial HTTP header selected ordinary reads");
    sendBytes(client, false, "\r\n");
    require(linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "HTTP preference used the wrong incoming direction");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        representation = mode;
        sendBytes(client, false, "abc");
    }
    require(strstr(sent, "\r\n\r\nabcabcabc") != NULL, "HTTP preference rejected mixed upload representations");
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        representation = mode;
        sendBytes(child, true, "xyz");
    }
    require(strstr(received, "\r\n\r\nxyzxyzxyz") != NULL, "HTTP preference rejected mixed response representations");
    sendBytes(client, false, "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n");
    require(opens == 1 && linePrefersOrdinaryReadDownstream(child), "reused HTTP child lost its read preference");
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    sendBytes(client, false, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n");
    require(opens == 2 && closes == 1 && linePrefersOrdinaryReadUpstream(client) &&
                ! linePrefersOrdinaryReadUpstream(child) && ! linePrefersOrdinaryReadDownstream(child),
            "HTTP-to-CONNECT transition reset the client preference or copied it to a new child");
    for (unsigned d = 0; d < 2; ++d)
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            line_t      *source       = d ? child : client;
            sbuf_t      *b            = makeInput(source, "opaque", mode);
            const bool   splice_input = sbufIsSplice(b);
            uintptr_t    identity     = (uintptr_t) b;
            const size_t before       = d ? received_len : sent_len;
            if (d)
                submitBody(source, true, b);
            else
                submitBody(source, false, b);
            require((d ? received_len : sent_len) == before + 6 &&
                        ! stringCompare((d ? received : sent) + before, "opaque"),
                    "persistent preference changed CONNECT payload");
            /* Ordinary admission may copy; only actual splice input uses the intact relay path. */
            if (splice_input)
                require(last_wrapper[d] == identity, "persistent preference changed CONNECT buffer forwarding");
        }
    clientClose();
    twfReleaseObservedLine(client);
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n");
    require(! linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "fresh CONNECT selected ordinary reads");
    clientClose();
    twfReleaseObservedLine(client);
    representation = saved_representation;
}

#if WW_HAVE_SPLICE
static void spliceRelayCases(tunnel_chain_t *chain, unsigned mode)
{
    hps_tstate_t  *ts                   = tunnelGetState(proxy);
    const unsigned saved_representation = representation;
    representation                      = mode;
    for (unsigned raw_fallback = 0; raw_fallback < 2; ++raw_fallback)
    {
        hps_local_user_t user = {.username = "alice", .password = "one"};
        ts->auth_mode         = raw_fallback ? kHpsAuthLocal : kHpsAuthNone;
        ts->users             = raw_fallback ? &user : NULL;
        ts->user_count        = raw_fallback;
        ts->fallback          = raw_fallback ? fallback : NULL;
        const char *request   = raw_fallback ? "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\nreplay"
                                             : "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\nearly";
        for (unsigned d = 0; d < 2; ++d)
            for (unsigned event = 0; event < 6; ++event)
            {
                resetClient(chain);
                automatic_response  = false;
                delay_establishment = true;
                sendBytes(client, false, request);
                sendBytes(child, true, "banner");
                if (! raw_fallback)
                {
                    require(! establishments && ! stringCompare(sent, "early") &&
                                ! stringCompare(received, "HTTP/1.1 200 Connection Established\r\n\r\nbanner"),
                            "CONNECT success barrier");
                }
                else
                    require(! establishments && ! stringCompare(sent, request) && ! stringCompare(received, "banner"),
                            "pre-Est fallback replay/reply");
                sent_len = received_len = 0;
                sent[0] = received[0] = 0;
                splice_writes[0] = splice_writes[1] = 0;
                if (event == 1)
                {
                    if (d)
                        submitClientPressure(true);
                    else
                        submitChildPressure(child, true);
                }
                nested_payload[d] = event == 2 || event == 3;
                nested_resume     = event == 2;
                finish_response   = d && event == 3;
                finish_request    = ! d && event == 3;
                if (event == 4)
                    close_on = d ? 3 : 8;
                pause_request      = ! d && event == 5;
                pause_response     = d && event == 5;
                line_t   *source   = d ? child : client;
                sbuf_t   *b        = makeInput(source, "prefix-body", mode);
                uintptr_t identity = (uintptr_t) b;
                if (d)
                    submitBody(source, true, b);
                else
                    submitBody(source, false, b);
                if (event == 1)
                {
                    require(! splice_writes[d] && ! (d ? received_len : sent_len), "paused splice escaped");
                    requireOrdinarySlots();
                    if (d)
                        submitClientPressure(false);
                    else
                        submitChildPressure(child, false);
                    require(! splice_writes[d], "retained splice did not materialize");
                }
                else
                {
                    /* Input submitted from the other line runs only after
                     * this handoff. A fresh ready splice keeps its wrapper. */
                    const unsigned delivered = event == 2 || (d && event == 3) ? 2 : 1;
                    require(splice_writes[d] == delivered, "ready splice delivery changed representation");
                    if (event != 2 && ! (d && event == 3))
                        require(last_wrapper[d] == identity, "ready relay replaced the wrapper");
                }
                const char *expected = event == 2 || (d && event == 3) ? "prefix-bodyNEW" : "prefix-body";
                require(! stringCompare(d ? received : sent, expected), "direct relay bytes/order");
                if (event == 5)
                {
                    sendBytes(d ? child : client, d != 0, "held");
                    require(splice_writes[d] == 1 && ! stringCompare(d ? received : sent, expected),
                            "Pause after direct handoff did not hold next input");
                    requireOrdinarySlots();
                    if (d)
                        submitClientPressure(false);
                    else
                        submitChildPressure(child, false);
                    require(! stringCompare(d ? received : sent, "prefix-bodyheld"), "paused suffix lost");
                }
                if (event == 3 || event == 4)
                    require(! lineIsAlive(client) && ! child, "direct callback close leaked association");
                clientClose();
                twfReleaseObservedLine(client);
                require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "direct relay reference leak");
            }
        ts->users      = NULL;
        ts->user_count = 0;
    }
    ts->auth_mode  = kHpsAuthNone;
    ts->fallback   = NULL;
    representation = saved_representation;
}
#endif

static void bypassEntryInit(tunnel_t *t, line_t *l)
{
    // This helper has no line state or cleanup obligations after Init.
    tunnelNextUpstreamInit(t, l);
    tunnelMakeTransparent(t, l, NULL);
}

static void bypassEntryUnexpected(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    require(false, "proxy called a bypassed child entry directly");
}

static void bypassEntryPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard buf;
    bypassEntryUnexpected(t, l);
}

static void bypassChildEntry(tunnel_chain_t *chain)
{
    entry->fnInitU     = bypassEntryInit;
    entry->fnPayloadU  = bypassEntryPayload;
    entry->fnPauseU    = bypassEntryUnexpected;
    entry->fnResumeU   = bypassEntryUnexpected;
    entry->fnFinishU   = bypassEntryUnexpected;
    tunnelBind(proxy, entry);
    tunnelBind(entry, next);

    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: a\r\n\r\n");
    require(opens == 1 && child != NULL && strstr(received, "200") != NULL, "bypassing entry lost CONNECT Init/Est");
    require(! tunnelIsEnabledForLine(entry, child) && tunnelIsEnabledForLine(entry, client),
            "child entry bypass used the wrong line");
    require(((hps_lstate_t *) lineGetState(child, proxy))->session->child_entry == entry,
            "fixture lost its bypassed branch entry");
    sendBytes(client, false, "after-bypass");
    require(! stringCompare(sent, "after-bypass"), "payload failed to reach the active child tunnel");
    submitClientPressure(true);
    require(child_pauses == 1 && producer_paused[1], "Pause failed to reach the active child tunnel");
    submitClientPressure(false);
    require(! producer_paused[1], "Resume failed to reach the active child tunnel");

    line_t *owned = child;
    lineRef(owned);
    clientClose();
    require(closes == 1 && child == NULL && ! lineIsAlive(owned), "Finish failed to close the exact owned child");
    lineUnref(owned);
    twfReleaseObservedLine(client);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "bypassed child leaked a line reference");
    tunnelBind(proxy, next);
}

static void runSuite(uint32_t large_size, uint32_t splice_limit)
{
    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;
    master_pool_t *large = masterpoolCreateWithCapacity(8), *small = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *splice = masterpoolCreateWithCapacity(8);
    master_pool_t *ios    = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool   = bufferpoolCreate(large,
                                           medium,
                                           small,
                                           4,
                                           large_size,
                                           MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                           4096,
                                           splice_limit,
                                           max((uint32_t) (large_size), (uint32_t) (splice_limit)));
    bufferpoolUpdateAllocationPaddings(pool, 64, 64, 64, 64);
    threadsafe_generic_pool_t *io_pool =
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(ios, sizeof(wio_t), 8);
    GSTATE.shortcut_buffer_pools = &pool;
    GSTATE.shortcut_wios_pools   = &io_pool;
    wloop_t *loop                = wloopCreate(WLOOP_FLAG_AUTO_FREE, pool, 0);
    GSTATE.shortcut_loops        = &loop;
    worker_t worker              = {.wid = 0, .buffer_pool = pool, .wios_pool = io_pool, .loop = loop};
    GSTATE.workers  = &worker;
    atomicStoreExplicit(&loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    testWorkerBindWID(0);
    localConfiguration();
    node_t local_node = {
        .type               = (char *) "HttpProxyServer",
        .next               = (char *) "out",
        .hash_next          = 1,
        .node_settings_json = cJSON_Parse(
            "{\"users\":[{\"username\":\"alice\",\"password\":\"one\"},{\"username\":\"bob\",\"password\":\"two\"}]}")};
    tunnel_t *smoke_proxy = httpproxyserverTunnelCreate(&local_node);
    require(smoke_proxy != NULL, "L1 local users require no account service");
    httpproxyserverTunnelDestroy(smoke_proxy, NULL);
    cJSON_Delete(local_node.node_settings_json);
    node_t node = {.type               = (char *) "HttpProxyServer",
                   .next               = (char *) "out",
                   .hash_next          = 1,
                   .node_settings_json = cJSON_Parse("{\"no-auth\":true}")};
    proxy       = httpproxyserverTunnelCreate(&node);
    require(proxy != NULL, "create");
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, proxy);
    tunnelBind(proxy, next);
    prev->fnFinishD             = previousFinish;
    prev->fnEstD                = previousEst;
    prev->fnPayloadD            = previousPayload;
    prev->fnPauseD              = previousPause;
    prev->fnResumeD             = previousResume;
    next->fnInitU               = childInit;
    next->fnPayloadU            = childPayload;
    next->fnFinishU             = childFinish;
    next->fnPauseU              = childPause;
    next->fnResumeU             = childResume;
    fallback             = tunnelCreate(NULL, 0, 0);
    fallback->fnInitU    = fallbackInit;
    fallback->fnPayloadU = childPayload;
    fallback->fnFinishU         = childFinish;
    fallback->fnPauseU   = childPause;
    fallback->fnResumeU  = childResume;
    fallback_proxy              = localConfig("{\"users\":[{\"username\":\"alice\",\"password\":\"one\"}]}", true);
    local_proxy                 = localConfig("{\"users\":[{\"username\":\"alice\",\"password\":\"one\"},"
                                              "{\"username\":\"bob\",\"password\":\"two\"}]}",
                              true);
    entry                       = tunnelCreate(NULL, 0, 0);
    tunnel_t       *path[]      = {prev, proxy, next, fallback, entry, fallback_proxy, local_proxy};
    tunnel_chain_t *chain       = twfChainCreate(path, ARRAY_SIZE(path), false);
    httpStartupCases(chain);
    deferredStartup(chain);
    inputAccumulatorCases(chain);
    bypassChildEntry(chain);
#if WW_HAVE_SPLICE
    spliceRelayCases(chain, 1);
    spliceRelayCases(chain, 2);
#endif
    fallbackCases(chain);
    localAuthentication(chain);
    httpBodyCases(chain);
#ifdef HPS_TRAILER_ALLOC_TEST
    trailerOwnerCases(chain);
#endif
    readPreferenceCases(chain);

    const char *get = "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: ignored.test\r\n\r\n";
    connectAdmissionCases(chain);
    for (unsigned paused = 0; paused < 2; ++paused)
    {
        finishBehindRawUpload(chain, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", 1, paused != 0);
        finishBehindRawUpload(chain, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", 8, paused != 0);
    }
    cachedTimeoutClock(chain, get);
    const char *fix_case = getenv("HPS_FIX_CASE");
    if (! fix_case || ! stringCompare(fix_case, "R1"))
    {
        largeDeliveries(chain, false, false);
        largeDeliveries(chain, true, false);
        largeDeliveries(chain, false, true);
    }
    pipelinePressure(chain, get);
    if (! fix_case || ! stringCompare(fix_case, "R3"))
        responseEof(chain, get);
    localCloseOrder(chain, get);
    for (unsigned event = 1; event <= 5; ++event)
    {
        resetClient(chain);
        close_on = event;
        sendBytes(client, false, get);
        if (event >= 4)
        {
            submitChildPressure(child, true);
            if (event == 5)
                submitChildPressure(child, false);
        }
        require(! lineIsAlive(client) && child == NULL, "re-entrant close did not settle both lines");
        require(closes == 1, "child closed more than once");
        twfReleaseObservedLine(client);
        require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "line reference leak");
    }
    resetClient(chain);
    sendBytes(client, false, get);
    sendBytes(client, false, get);
    require(opens == 1 && establishments == 1, "same authority did not reuse child");
    sendBytes(client, false, "GET http://127.0.0.1:81/b HTTP/1.1\r\nHost: a\r\n\r\n");
    require(opens == 2 && closes == 1 && establishments == 1, "destination replacement or Est count");
    line_t *lost = child;
    lineRef(lost);
    childEof();
    require(! lineIsAlive(lost) && lineIsAlive(client), "idle child loss killed client or retained child");
    lineUnref(lost);
    child = NULL;
    sendBytes(client, false, get);
    require(opens == 3 && establishments == 1, "idle child loss prevented a fresh request");
    clientClose();
    twfReleaseObservedLine(client);

    resetClient(chain);
    refuse = true;
    sendBytes(client, false, "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: a\r\n\r\n");
    require(! lineIsAlive(client) && strstr(received, "502") && ! strstr(received, "200"),
            "CONNECT failure became success");
    twfReleaseObservedLine(client);

    for (size_t split = 1; split < stringLength(get); ++split)
    {
        resetClient(chain);
        char prefix[256];
        memoryCopy(prefix, get, split);
        prefix[split] = 0;
        sendBytes(client, false, prefix);
        require(opens == 0, "partial request header opened destination");
        sendBytes(client, false, get + split);
        require(opens == 1 && strstr(received, "\r\n\r\nok"), "fragmented header lost bytes");
        clientClose();
        twfReleaseObservedLine(client);
    }
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, "POST http://127.0.0.1:80/a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n");
    submitChildPressure(child, true);
    sendBytes(client, false, "abc");
    require(request_writes == 1, "upload crossed Pause");
    submitChildPressure(child, false);
    require(request_writes == 2, "upload did not resume");
    const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    for (size_t i = 0; i < stringLength(response); ++i)
    {
        char byte[] = {response[i], 0};
        sendBytes(child, true, byte);
    }
    require(strstr(received, "\r\n\r\nok") != NULL, "fragmented response lost bytes");
    clientClose();
    twfReleaseObservedLine(client);
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, get);
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokUNSOLICITED");
    require(! lineIsAlive(client) && opens == 1, "unsolicited response bytes advanced exchange");
    twfReleaseObservedLine(client);

    resetClient(chain);
    automatic_response  = false;
    delay_establishment = true;
    submitClientPressure(true);
    sendBytes(client, false, "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: a\r\n\r\nearly");
    sendBytes(child, true, "banner");
    require(client_writes == 0 && request_writes == 0, "paused CONNECT success or early data escaped");
    submitClientPressure(false);
    require(! establishments && strstr(received, "200 Connection Established\r\n\r\nbanner") != NULL &&
                request_writes == 1,
            "CONNECT success/data ordering");
    clientClose();
    twfReleaseObservedLine(client);
    resetClient(chain);
    refuse   = true;
    close_on = 3;
    sendBytes(client, false, "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: a\r\n\r\n");
    require(! lineIsAlive(client) && closes == 0, "error write reflected child Finish");
    twfReleaseObservedLine(client);
    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, get);
    char informationals[2048] = {0};
    for (unsigned i = 0; i < 33; ++i)
        strcat(informationals, "HTTP/1.1 103 Early Hints\r\n\r\n");
    sendBytes(child, true, informationals);
    require(! lineIsAlive(client) && strstr(received, "502"), "informational limit");
    twfReleaseObservedLine(client);

    tunnel_t                      *auth = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), 0);
    authenticationclient_tstate_t *ats  = tunnelGetState(auth);
    require(mutexTryInit(&ats->control_mutex) && rwlockTryInit(&ats->users_lock), "auth locks");
    users_t users;
    require(usersCreate(&users), "users table");
    cJSON *user_json = cJSON_Parse("{\"id\":1001,\"password\":\"user:pass\",\"enabled\":true}");
    require(usersAddUserFromJson(&users, user_json), "test account");
    cJSON_Delete(user_json);
    ats->started = ats->clock_loaded = true;
    ats->users        = &users;
    ats->users_loaded = ats->authenticated = true;
    ats->users_generation                  = 7;
    hps_tstate_t *pts                      = tunnelGetState(proxy);
    pts->auth_mode                         = kHpsAuthTracked;
    pts->auth                              = auth;
    const char *authenticated_get          = "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: a\r\n"
                                             "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n";
    resetClient(chain);
    user_handle_t inherited = {.generation = 1, .user_id = 42};
    lineAddUser(client, &inherited, "inherited", "value");
    for (unsigned i = 0; i < 8; ++i)
        sendBytes(client, false, authenticated_get);
    require(opens == 1 && lineGetUserAuthCount(client) == 1 && lineGetUserAuthCount(child) == 2,
            "stable auth snapshot failed reuse or grew markers");
    require(lineHasAuthenticatedCredentials(child, "user", "pass"), "child raw credentials missing");
    require(lineHasAuthenticatedCredentials(child, "inherited", "value"), "inherited marker lost");
    ats->authenticated = false;
    sendBytes(client, false, authenticated_get);
    require(lineIsAlive(client) && opens == 1, "loaded offline authentication rejected a new HTTP request");
    ats->authenticated = true;
    atomicIncU64(&ats->users_generation);
    sendBytes(client, false, authenticated_get);
    require(opens == 2 && closes == 1, "generation change reused old child");
    userSetEnabled(usersLookupByIdentifier(&users, 1001), false);
    sendBytes(client, false, authenticated_get);
    require(! lineIsAlive(client) && opens == 2 && strstr(received, "407"),
            "disabled account bypassed reauthentication");
    twfReleaseObservedLine(client);
    resetClient(chain);
    userSetEnabled(usersLookupByIdentifier(&users, 1001), true);
    ats->authenticated = false;
    automatic_response = false;
    sendBytes(client, false, authenticated_get);
    require(lineIsAlive(client) && opens == 1, "loaded offline first HTTP request failed");
    ats->auth_rejected = true;
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
    require(lineIsAlive(client) && strstr(received, "200 OK"), "rejection interrupted an authorized exchange");
    sendBytes(client, false, authenticated_get);
    require(! lineIsAlive(client) && opens == 1 && strstr(received, "503"), "reused HTTP request bypassed rejection");
    ats->auth_rejected = false;
    twfReleaseObservedLine(client);
    resetClient(chain);
    ats->authenticated = true;
    userSetEnabled(usersLookupByIdentifier(&users, 1001), true);
    for (unsigned i = 0; i < kLineMaxUsers; ++i)
        lineAddUser(client, &inherited, NULL, NULL);
    sendBytes(client, false, authenticated_get);
    require(! lineIsAlive(client) && opens == 0 && strstr(received, "503"), "marker capacity did not refuse locally");
    twfReleaseObservedLine(client);
    /* Exercise real tracked lookup outcomes without replacing AuthenticationClient. */
    pts->fallback   = fallback;
    user_t *account = usersLookupByIdentifier(&users, 1001);
    for (unsigned failure = 0; failure < 7; ++failure)
    {
        fallbackStart(chain);
        ats->auth_rejected = failure == 0;
        ats->users         = failure == 1 ? NULL : &users;
        userSetEnabled(account, failure != 2);
        userSetClientViewExpiry(account, 1, failure == 3);
        account->limit.traffic.total = failure == 4 ? 1 : 0;
        if (failure == 4)
            userAddTraffic(account, 2, 0);
        userSetId(account, failure == 5 ? 0 : 1001);
        const char *wire = failure == 6 ? "GET http://a/ HTTP/1.1\r\nHost: a\r\n"
                                          "Proxy-Authorization: Basic Ym9iOnR3bw==\r\n\r\n"
                                        : authenticated_get;
        sendBytes(client, false, wire);
        require(fallback_opens == 1 && opens == 1 && ! received_len && ! stringCompare(sent, wire),
                "tracked denial did not select exact fallback");
        clientClose();
        twfReleaseObservedLine(client);
    }
    ats->auth_rejected = false;
    userSetId(account, 1001);
    userSetClientViewExpiry(account, 0, false);
    account->limit.traffic.total = 0;
    pts->fallback                = NULL;
    pts->auth_mode               = kHpsAuthNone;
    pts->auth                    = NULL;
    usersDestroy(&users);
    rwlockDestroy(&ats->users_lock);
    mutexDestroy(&ats->control_mutex);
    tunnelDestroy(auth);

    resetClient(chain);
    automatic_response = false;
    sendBytes(client, false, get);
    submitClientPressure(true);
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    require(client_writes == 0, "payload crossed Pause");
    submitClientPressure(false);
    require(strstr(received, "\r\n\r\nok") != NULL, "Resume lost response order");
    sendBytes(client, false, get);
    submitClientPressure(true);
    sendBytes(child, true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    httpproxyserverTunnelOnWorkerQuiesce(proxy, 0, NULL);
    httpproxyserverTunnelOnWorkerStop(proxy, 0, NULL);
    require(child == NULL && lineIsAlive(client), "drain borrowed/owned distinction");
    sendBytes(client, false, get);
    require(opens == 1, "late drain payload reopened a child");
    clientClose();
    twfReleaseObservedLine(client);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "final line leak");
    tunnel_t *stopped = proxy;
    proxy             = local_proxy;
    tunnelBind(prev, proxy);
    tunnelBind(proxy, next);
    resetClient(chain);
    require(wloopCloseNormalAdmission(loop), "could not request owner quiescence");
    wloopBeginQuiesce(loop);
    sendBytes(client, false, "CONNECT a:443 HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n");
    require(! lineIsAlive(client) && ! opens && ! closes && ! client_writes && ! wloopNTimers(loop),
            "rejected startup wake leaked or notified an uninitialized child");
    twfReleaseObservedLine(client);
    resetClient(chain);
    require(! lineIsAlive(client) && ! opens && ! closes && ! wloopNTimers(loop),
            "rejected timer left server state alive");
    twfReleaseObservedLine(client);
    restoreProxy(stopped);
    twfChainDestroy(chain);
    httpproxyserverTunnelDestroy(proxy, NULL);
    httpproxyserverTunnelDestroy(fallback_proxy, NULL);
    httpproxyserverTunnelDestroy(local_proxy, NULL);
    tunnelDestroy(entry);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    tunnelDestroy(fallback);

    cJSON_Delete(node.node_settings_json);
    wloopDestroy(&loop);
    testWorkerUnbindWID();
    threadsafegenericpoolDestroy(io_pool);
    bufferpoolDestroy(pool);
    masterpoolMakeEmpty(large);
    masterpoolMakeEmpty(small);
    masterpoolMakeEmpty(medium);
    masterpoolMakeEmpty(splice);
    masterpoolMakeEmpty(ios);
    masterpoolDestroy(large);
    masterpoolDestroy(small);
    masterpoolDestroy(medium);
    masterpoolDestroy(splice);
    masterpoolDestroy(ios);
    puts("http_proxy_server_lifecycle: passed");
}

int main(void)
{
    require(userTestRuntimeInitialize(), "user runtime initialization");
    testSpliceInventoryInitialize(64);
    testCaseSet("http_proxy_server_lifecycle_test");
    runSuite(32768, 32768);
    runSuite(LARGE_BUFFER_SIZE_RAM_HIGH, SPLICE_PAYLOAD_LIMIT);
    runSuite(65536, 4U * 1024U * 1024U);
#if WW_HAVE_SPLICE
    for (representation = 1; representation <= 2; ++representation)
        runSuite(32768, 32768);
#endif
    userTestRuntimeCleanup();
    return 0;
}
