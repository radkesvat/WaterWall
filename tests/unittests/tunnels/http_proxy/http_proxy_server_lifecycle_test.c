/* CTest: waterwall.http_proxy_server_lifecycle_unit
 * A source owns one observed stream. HttpProxyServer selects the backend
 * only after parsing the request. Both endpoints see the very same line. */
#include "AuthenticationClient/structure.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/splice_inventory.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "HttpProxyServer/internal.h"
#include "splice_buffer.h"
#include "wevent.h"
#include "wloop_internal.h"

#ifdef HPS_CLOCK_TEST
#include "fixtures/controlled_clock.h"
#endif

#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

static tunnel_t   *prev, *proxy, *next, *fallback, *local_proxy, *entry;
static tunnel_t   *backend;
static line_t     *client;
static unsigned    opens, closes, client_finishes, establishments, fallback_opens;
static unsigned    source_cleanups, backend_cleanups, aborted_endpoints, client_writes, request_writes;
static size_t      received_len, sent_len, received_at_finish, sent_at_finish;
static char        received[4 * 1024 * 1024 + 65536], sent[4 * 1024 * 1024];
static bool        delay_establishment, refuse, finish_request, pause_request, pause_response;
static bool        in_backend_init, establish_on_request, pause_on_init, answer_on_request;
static bool        reject_open_in_init;
static unsigned    init_burst;
static const char *init_banner;
static unsigned    representation;
static uintptr_t   last_wrapper[2];
static unsigned    splice_writes[2];
static unsigned    close_on; /* Client close during Init, Est, Payload or a pressure change. */

static const char get_request[]     = "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: ignored.test\r\n\r\n";
static const char connect_request[] = "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n";
static const char connect_success[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
static const char ok_response[]     = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

static hps_session_t *session(void)
{
    return lineGetState(client, proxy);
}

static void requireOrdinarySlots(void)
{
    if (! lineTunnelIsAttached(client, proxy))
        return;
    for (unsigned d = 0; d < 2; ++d)
    {
        const sbuf_t *header = session()->directions[d].output;
        require(! header || ! sbufIsSplice(header), "generated HTTP header is pipe-backed");
    }
}

/* Only the outer fixture root may advance the loop. A submission from
 * a handler waits behind its caller, including a reverse reply in Init. */
static void settleServer(void)
{
    worker_t *worker = getWorker(0);
    if (worker->dispatch.active || worker->dispatch.driving)
        return;
    wloop_t *loop = worker->loop;
    for (unsigned i = 0; ! list_empty(&loop->deferred) || ! list_empty(&loop->deferred_ready); ++i)
        require(i < 256 && wloopProcessEvents(loop, 0) >= 0, "proxy server pump did not settle");
}

static void useProxy(tunnel_t *selected)
{
    tunnelBind(prev, selected);
    tunnelBind(selected, next);
    tunnelBindDown(selected, fallback);
    proxy = selected;
}

static void clientClose(void)
{
    if (lineCanStartWork(client, prev))
        tunnelCloseFrom(prev, client);
    settleServer();
}

static void backendEof(void)
{
    require(backend && lineCanStartWork(client, backend), "EOF from an inactive backend");
    tunnelCloseFrom(backend, client);
    settleServer();
}

static void finishCase(void)
{
    clientClose();
    require(source_cleanups == 1 && backend_cleanups == opens && ! backend, "endpoint cleanup count");
    require(! twfComponentTimers(getWorkerLoop(0)), "server timer survived retirement");
    twfReleaseObservedLine(client);
    client = NULL;
}

static bool close_after_pressure;

static bool producerPaused(unsigned downstream)
{
    tunnel_t *producer = downstream ? backend : prev;
    return producer && lineTunnelIsAttached(client, producer) && tunnelConsumerPaused(producer, client, ! downstream);
}

static void submitClientPressure(bool paused)
{
    if (paused)
        tunnelHoldPressure(prev, client, false);
    else
        tunnelReleaseDownstreamInput(prev, client);
    settleServer();
}

static void submitBackendPressure(bool paused)
{
    require(backend != NULL, "pressure from an inactive backend");
    if (paused)
        tunnelHoldPressure(backend, client, true);
    else
        tunnelReleaseUpstreamInput(backend, client);
    if ((paused && (close_on == 4 || close_on == 8)) || (! paused && close_on == 5))
    {
        require(tunnelConsumerPaused(prev, client, true) == paused, "wrong pressure at source close");
        close_on             = 0;
        close_after_pressure = true;
        tunnelDownstreamEst(prev, client);
    }
    settleServer();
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

static void submitBody(bool downstream, sbuf_t *buf)
{
    require(lineIsAlive(client), "Payload on a retired line");
    if (downstream)
    {
        require(backend != NULL, "response without a backend");
        tunnelPrevDownstreamPayload(backend, client, buf);
    }
    else
        tunnelNextUpstreamPayload(prev, client, buf);
    settleServer();
}

static void sendBytes(bool downstream, const char *bytes)
{
    submitBody(downstream, makeInput(client, bytes, representation));
    requireOrdinarySlots();
}

static void recordPayload(bool downstream, line_t *l, sbuf_t *b)
{
    require(l == client && ! in_backend_init, "payload escaped its line or entered unfinished Init");
    requireOrdinarySlots();
    char   *output   = downstream ? received : sent;
    size_t *used     = downstream ? &received_len : &sent_len;
    size_t  capacity = downstream ? sizeof(received) : sizeof(sent);
    size_t  n        = sbufGetLength(b);
    require(n < capacity - *used, "test output capacity");
    require(sbufGetHeadroom(b) >= bufferpoolGetLargeBufferPadding(lineGetBufferPool(l)),
            "proxy header or replayed input lost onward padding");
    last_wrapper[downstream] = (uintptr_t) b;
    splice_writes[downstream] += sbufIsSplice(b);
    sbufReadRangeToMemory(b, output + *used, (uint32_t) n);
    *used += n;
    output[*used] = 0;
    if (downstream)
        ++client_writes;
    else
        ++request_writes;
    lineReuseBuffer(l, b);
}

static void previousFinish(tunnel_t *t, line_t *l)
{
    require(t == prev && l == client && ! client_finishes, "wrong or duplicate client Finish");
    ++client_finishes;
    received_at_finish = received_len;
}

static void previousEst(tunnel_t *t, line_t *l)
{
    require(t == prev && l == client && ! in_backend_init, "Est escaped its line or entered unfinished Init");
    ++establishments;
    if (close_on == 1 || close_on == 2 || close_after_pressure)
        clientClose();
}

static input_result_t previousPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    require(t == prev, "response reached the wrong source");
    recordPayload(true, l, b);
    if (close_on == 3)
        clientClose();
    else if (pause_response)
    {
        pause_response = false;
        submitClientPressure(true);
    }
    return kInputReady;
}

static twf_payload_gate_t relay_gates[2];

static void endpointCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    require(l == client, "cleanup received a different line");
    // A canceled handoff has no explicit release before this line is reused.
    relay_gates[t == prev].line = NULL;
    aborted_endpoints += reason == kLineCleanupAbort;
    if (t == prev)
        ++source_cleanups;
    else
    {
        require(t == backend, "cleanup of an unselected backend");
        ++backend_cleanups;
        backend = NULL;
    }
}

static void backendFinish(tunnel_t *t, line_t *l)
{
    require(l == client && t == backend && ! closes, "wrong or duplicate backend Finish");
    ++closes;
    sent_at_finish = sent_len;
}

static void backendInit(tunnel_t *t, line_t *l)
{
    require(l == client && ! opens && (t == next || t == fallback), "branch did not extend the original line once");
    require(lineIsFallback(l) == (t == fallback), "wrong fallback marker at Init");
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp,
            "backend TCP transport");
    require(lineGetRoutingContext(l)->local_listener_port == 8080 &&
                lineGetRoutingContext(l)->peer_source_port == 54321 && lineGetSourceAddressContext(l)->proto_tcp,
            "ingress context did not survive selection");
    const bool http = session()->phase == kHpsAwaitFinal;
    require(linePrefersOrdinaryReadUpstream(l) == http && linePrefersOrdinaryReadDownstream(l) == http,
            "backend Init saw incorrect ordinary read preferences");
    backend = t;
    ++opens;
    fallback_opens += t == fallback;
    in_backend_init = true;
    if (reject_open_in_init)
    {
        require(tunnelTryRejectOpen(t, l, kLineFailureSetup, 0), "HTTP could not answer a setup refusal in Init");
        require(! backend_cleanups && ! client_writes, "opening refusal reentered the proxy during Init");
        in_backend_init = false;
        return;
    }
    if (! delay_establishment || close_on == 1)
        tunnelPrevDownstreamEst(t, l);
    for (unsigned i = 0; i < init_burst; ++i)
        tunnelPrevDownstreamEst(t, l);
    if (pause_on_init)
        tunnelHoldPressure(t, l, true);
    if (init_banner)
        tunnelPrevDownstreamPayload(t, l, makeInput(l, init_banner, representation));
    if (refuse)
        backendEof();
    in_backend_init = false;
}

static input_result_t backendPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    require(t == backend, "request reached the wrong backend");
    recordPayload(false, l, b);
    if (finish_request)
    {
        backendEof();
        return kInputReady;
    }
    if (request_writes == 1 && establish_on_request)
        tunnelPrevDownstreamEst(t, l);
    if (close_on == 8 || pause_request)
    {
        pause_request = false;
        submitBackendPressure(true);
    }
    if (request_writes == 1 && answer_on_request)
        tunnelPrevDownstreamPayload(t, l, makeInput(l, ok_response, representation));
    return kInputReady;
}

static void startClient(tunnel_chain_t *chain, uint8_t protocol)
{
    require(proxy->chain == chain && prev->next == proxy && ! backend, "previous session still active or wrong proxy");
    init_burst = opens = closes = client_finishes = establishments = fallback_opens = 0;
    source_cleanups = backend_cleanups = aborted_endpoints = client_writes = request_writes = 0;
    received_len = sent_len = received_at_finish = sent_at_finish = 0;
    sent[0] = received[0] = 0;
    splice_writes[0] = splice_writes[1] = 0;
    last_wrapper[0] = last_wrapper[1] = 0;
    delay_establishment = refuse = finish_request = pause_request = pause_response = false;
    in_backend_init = establish_on_request = pause_on_init = answer_on_request = false;
    reject_open_in_init                                                        = false;
    close_on                                                                   = 0;
    close_after_pressure                                                       = false;
    init_banner                                                                = NULL;
    client                                                                     = twfObservedLine(prev);
    lineGetRoutingContext(client)->local_listener_port                         = 8080;
    lineGetRoutingContext(client)->peer_source_port                            = 54321;
    require(addresscontextSetIpAddress(lineGetSourceAddressContext(client), "127.0.0.2"), "source address");
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(client), protocol);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(client), protocol);
    tunnelNextUpstreamInit(prev, client);
    require(! linePrefersOrdinaryReadUpstream(client) && ! linePrefersOrdinaryReadDownstream(client),
            "server chose read preferences before request selection");
}

static void resetClient(tunnel_chain_t *chain)
{
    startClient(chain, IP_PROTO_TCP);
}

static void refuseDatagram(tunnel_chain_t *chain)
{
    /* A dual listener offers the exact transport of each accepted line. */
    startClient(chain, IP_PROTO_UDP);
    require(! lineIsAlive(client) && ! client->aborting && client_finishes == 1 && ! opens && ! client_writes &&
                ! establishments,
            "UDP refusal did not close only the initialized source");
    finishCase();
}

static void fireServerTimer(void)
{
    wtimer_t *timer = session()->timer.timer;
    require(timer != NULL, "missing server deadline timer");
    wtimerTestDispatchRepeating(timer);
    settleServer();
}

#include "http_proxy_server_auth.h"
#include "http_proxy_server_buffers.h"

static void requireExchangeClosed(void)
{
    require(! lineIsAlive(client) && ! client->aborting && ! aborted_endpoints && client_finishes == 1 && closes == 1,
            "a completed exchange did not close both ends normally");
    require(sent_at_finish == sent_len && received_at_finish == received_len, "Finish overtook stream data");
    require(strstr(sent, "\r\nConnection: close\r\n") && strstr(received, "\r\nConnection: close\r\n"),
            "ordinary HTTP did not advertise close on both legs");
}

static void singleExchange(tunnel_chain_t *chain)
{
    /* Neither the coalesced request nor later input may open another
     * backend, change the route or leak into the first request body. */
    const char *post    = "POST http://first.test:8080/upload HTTP/1.1\r\nHost: ignored.test\r\n"
                          "Connection: keep-alive\r\nContent-Length: 3\r\n\r\nabc";
    const char *extra[] = {"GET http://first.test:8080/again HTTP/1.1\r\nHost: first.test\r\n\r\n",
                           "CONNECT second.test:443 HTTP/1.1\r\nHost: second.test\r\n\r\n"};
    for (unsigned i = 0; i < ARRAY_SIZE(extra); ++i)
    {
        resetClient(chain);
        char wire[512];
        stringNPrintf(wire, sizeof(wire), "%s%s", post, extra[i]);
        sendBytes(false, wire);
        sendBytes(false, get_request);
        const char *body = strstr(sent, "\r\n\r\n");
        require(opens == 1 && ! client_writes && body && ! stringCompare(body + 4, "abc") &&
                    strstr(sent, "POST /upload HTTP/1.1\r\nHost: first.test:8080\r\n") && ! strstr(sent, "keep-alive"),
                "pipelined input changed the active exchange");
        sendBytes(true, "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok");
        requireExchangeClosed();
        require(! strstr(received, "keep-alive") && strstr(received, "\r\n\r\nok") && opens == 1,
                "the first response did not end the exchange");
        finishCase();
    }

    /* A fixed body need not be followed by another request or backend EOF. */
    for (size_t split = 1; split < stringLength(get_request); ++split)
    {
        resetClient(chain);
        char prefix[sizeof(get_request)];
        memoryCopy(prefix, get_request, split);
        prefix[split] = 0;
        sendBytes(false, prefix);
        require(! opens, "an incomplete header opened a backend");
        sendBytes(false, get_request + split);
        require(opens == 1 && strstr(sent, "GET /a HTTP/1.1\r\n"), "fragmented request lost its target");
        sendBytes(true, ok_response);
        requireExchangeClosed();
        require(strstr(received, "\r\n\r\nok") != NULL, "fragmented request lost its response");
        finishCase();
    }

    resetClient(chain);
    sendBytes(false, "HEAD http://a/ HTTP/1.1\r\nHost: a\r\n\r\n");
    sendBytes(true, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
    requireExchangeClosed();
    require(strstr(received, "Content-Length: 1000\r\n") != NULL, "HEAD dropped the declared representation size");
    finishCase();

    resetClient(chain);
    sendBytes(false, get_request);
    sendBytes(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokUNSOLICITED");
    require(! lineIsAlive(client) && opens == 1 && ! strstr(received, "UNSOLICITED"),
            "unsolicited response bytes escaped the first exchange");
    finishCase();
}

static void httpStartupCases(tunnel_chain_t *chain)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        resetClient(chain);
        delay_establishment  = true;
        establish_on_request = mode == 1;
        finish_request       = mode == 2;
        sendBytes(false,
                  "POST http://127.0.0.1:80/start HTTP/1.1\r\nHost: ignored.test\r\nContent-Length: 6\r\n\r\nold");
        require(request_writes && strstr(sent, "POST /start HTTP/1.1\r\n"), "HTTP startup waited for Est");
        if (finish_request)
        {
            require(! lineIsAlive(client) && ! closes && ! establishments && request_writes == 1 &&
                        strstr(received, "502 Bad Gateway"),
                    "first write refusal lost the failure response");
            finishCase();
            continue;
        }
        require(session()->phase == kHpsAwaitFinal && session()->established == establish_on_request &&
                    (session()->connect_at == 0) == establish_on_request,
                "first write changed the connect deadline without transport Est");
        sendBytes(false, "new");
        require(strstr(sent, "\r\n\r\noldnew") != NULL, "the request body was lost or reordered");
        const unsigned writes = request_writes;
        tunnelPrevDownstreamEst(next, client);
        tunnelPrevDownstreamEst(next, client);
        settleServer();
        require(session()->established && ! session()->connect_at && establishments == 2U + establish_on_request &&
                    request_writes == writes,
                "late or repeated Est was suppressed or replayed the request");
        sendBytes(true, ok_response);
        requireExchangeClosed();
        finishCase();
    }

    resetClient(chain);
    answer_on_request   = true;
    delay_establishment = true;
    sendBytes(false, get_request);
    requireExchangeClosed();
    require(! establishments && strstr(received, "\r\n\r\nok"), "a reply from request delivery required Est");
    finishCase();
}

static void requireOpeningReply(const char *status)
{
    require(! lineIsAlive(client) && ! client->aborting && ! aborted_endpoints && ! closes && client_finishes == 1 &&
                client_writes == 1 && received_at_finish == received_len && strstr(received, status) &&
                strstr(received, "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            "opening refusal lost, replaced or repeated the selected error");
    finishCase();
}

static void openingFailureCases(tunnel_chain_t *chain)
{
    resetClient(chain);
    reject_open_in_init = true;
    sendBytes(false, get_request);
    require(! request_writes, "a request entered the refused backend");
    requireOpeningReply("502 Bad Gateway");

    /* The same callback can still parse the body and submit a local 400
     * before the dispatcher acts on the refusal from Init. */
    const char *invalid_chunk = "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n";
    resetClient(chain);
    reject_open_in_init = true;
    sendBytes(false, invalid_chunk);
    require(opens == 1 && ! request_writes, "expected refusal in Init before the invalid chunk was parsed");
    requireOpeningReply("400 Bad Request");

    /* A completed upload can still be waiting for the dial. A local error
     * can also be waiting for client credit when the same dial fails. */
    const struct
    {
        unsigned       local_error;
        line_failure_t failure;
        const char    *status;
    } cases[] = {{0, kLineFailureConnect, "502 Bad Gateway"},
                 {0, kLineFailureConnectTimeout, "504 Gateway Timeout"},
                 {400, kLineFailureConnectTimeout, "400 Bad Request"},
                 {504, kLineFailureConnect, "504 Gateway Timeout"}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        resetClient(chain);
        delay_establishment = true;
        submitClientPressure(true);
        sendBytes(false, cases[i].local_error == 400 ? invalid_chunk : get_request);
        require(backend && request_writes == 1 && session()->upload_stopped, "expected a pending dial after upload");
        if (cases[i].local_error == 504)
        {
            const hps_tstate_t *settings = tunnelGetState(proxy);
            getWorkerLoop(0)->cur_hrtime = (session()->connect_at + settings->connect_timeout) * 1000;
            fireServerTimer();
            wloopUpdateTime(getWorkerLoop(0));
        }
        require(session()->phase == (cases[i].local_error ? kHpsError : kHpsAwaitFinal),
                "wrong local error state before opening refusal");
        wloopEnterOperation();
        require(tunnelTryRejectOpen(backend, client, cases[i].failure, 0), "opening refusal lost its HTTP owner");
        if (cases[i].local_error == 504)
        {
            // An idle check in the same batch precedes delivery of the
            // rejection. The line deadline already bounds the waiting 504.
            const hps_tstate_t *settings = tunnelGetState(proxy);
            getWorkerLoop(0)->cur_hrtime = (session()->progress_at + settings->idle_timeout) * 1000;
            wtimerTestDispatchRepeating(session()->timer.timer);
            require(session()->phase == kHpsError, "idle check discarded a pending error during close");
            wloopUpdateTime(getWorkerLoop(0));
        }
        wloopLeaveOperation(getWorkerLoop(0));
        settleServer();
        require(! backend && ! client_writes && lineIsAlive(client) && lineHasCloseDeadline(client) &&
                    tunnelFinishIsDeferred(proxy, client),
                "a refused opening did not wait for client credit under the close deadline");
        submitClientPressure(false);
        requireOpeningReply(cases[i].status);
    }

    resetClient(chain);
    delay_establishment = true;
    sendBytes(false, get_request);
    wloopEnterOperation();
    require(tunnelTryRejectOpen(backend, client, kLineFailureConnect, 0), "failed to schedule opening refusal");
    tunnelCloseFrom(prev, client);
    wloopLeaveOperation(getWorkerLoop(0));
    settleServer();
    require(! lineIsAlive(client) && ! client_writes && ! client_finishes,
            "opening refusal answered a departed client");
    finishCase();

    for (unsigned paused = 0; paused < 2; ++paused)
    {
        resetClient(chain);
        delay_establishment = true;
        if (paused)
            submitClientPressure(true);
        sendBytes(false, connect_request);
        require(backend && ! tunnelTryRejectOpen(backend, client, kLineFailureConnect, 0),
                "CONNECT opted in to ordinary HTTP opening errors");
        tunnelFailLine(backend, client);
        require(! lineIsAlive(client) && client->aborting && ! client_finishes &&
                    ! stringCompare(received, paused ? "" : connect_success),
                "CONNECT changed its reply after dial failure");
        finishCase();
    }
}

static void connectAdmissionCases(tunnel_chain_t *chain)
{
    const char *early = "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\nearly";
    for (unsigned timing = 0; timing < 3; ++timing)
    {
        resetClient(chain);
        delay_establishment = timing != 1;
        init_banner         = "banner";
        sendBytes(false, early);
        require(lineIsAlive(client) && backend == next && session()->phase == kHpsRelay &&
                    session()->established == ! delay_establishment &&
                    (session()->connect_at == 0) == ! delay_establishment,
                "CONNECT admission incorrectly required or synthesized transport Est");
        require(! stringCompare(received, "HTTP/1.1 200 Connection Established\r\n\r\nbanner") &&
                    ! stringCompare(sent, "early") && client_writes == 2 && request_writes == 1,
                "CONNECT did not order the success reply before the banner");
        if (timing == 2)
        {
            tunnelPrevDownstreamEst(next, client);
            tunnelPrevDownstreamEst(next, client);
            settleServer();
            require(session()->established && ! session()->connect_at && client_writes == 2,
                    "late Est repeated CONNECT success or left the deadline armed");
        }
        require(establishments == timing, "wrong number of CONNECT Est notifications");
        backendEof();
        require(! lineIsAlive(client) && ! client->aborting && ! closes && client_finishes == 1 && client_writes == 2,
                "CONNECT EOF emitted another HTTP reply or reflected Finish");
        finishCase();
    }

    /* The backend may send Est and a greeting, then refuse the request
     * during Init. The refusal must win even across a dispatcher yield. */
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        resetClient(chain);
        refuse              = true;
        delay_establishment = mode == 0;
        if (mode)
            init_banner = "banner";
        if (mode == 2)
            init_burst = 130;
        sendBytes(false, early);
        require(! lineIsAlive(client) && ! closes && ! request_writes && client_writes == 1 &&
                    strstr(received, "502 Bad Gateway") && ! strstr(received, "200") && ! strstr(received, "banner"),
                "an immediate refusal escaped CONNECT admission");
        finishCase();
    }

    for (unsigned eof = 0; eof < 2; ++eof)
    {
        resetClient(chain);
        delay_establishment = true;
        submitClientPressure(true);
        sendBytes(false, early);
        require(backend && ! client_writes && ! request_writes && producerPaused(1),
                "a paused client allowed an early CONNECT handoff");
        sendBytes(true, "banner");
        if (eof)
            backendEof();
        require(lineIsAlive(client) && ! client_writes && ! request_writes, "CONNECT data crossed Pause");
        submitClientPressure(false);
        if (eof)
            require(! lineIsAlive(client) && ! closes && client_writes == 1 && ! request_writes &&
                        strstr(received, "502 Bad Gateway") && ! strstr(received, "200") &&
                        ! strstr(received, "banner"),
                    "EOF before CONNECT success failed to replace the held reply");
        else
            require(! establishments &&
                        ! stringCompare(received, "HTTP/1.1 200 Connection Established\r\n\r\nbanner") &&
                        ! stringCompare(sent, "early"),
                    "CONNECT Resume lost startup order");
        finishCase();
    }
}

static void httpBodyCases(tunnel_chain_t *chain)
{
    for (unsigned http10 = 0; http10 < 2; ++http10)
    {
        resetClient(chain);
        sendBytes(false,
                  http10 ? "GET http://a/ HTTP/1.0\r\nHost: a\r\n\r\n"
                         : "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
                           "Trailer: X-End\r\n\r\n3;x=y\r\nabc\r\n0\r\nX-End: yes\r\n\r\n");
        if (! http10)
            require(strstr(sent, "3;x=y\r\nabc\r\n0\r\nX-End: yes\r\n\r\n") != NULL, "chunked upload lost a trailer");
        sendBytes(true,
                  "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n"
                  "Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n"
                  "3\r\nxyz\r\n0\r\nX-End: yes\r\n\r\n");
        requireExchangeClosed();
        requireOrdinarySlots();
        if (http10)
            require(! strstr(received, "103") && ! strstr(received, "Transfer-Encoding") &&
                        strstr(received, "\r\n\r\nxyz") && ! strstr(received, "X-End"),
                    "HTTP/1.0 dechunking or trailer handling");
        else
            require(strstr(received, "103 Early Hints") && strstr(received, "3\r\nxyz\r\n0\r\nX-End: yes\r\n\r\n"),
                    "informational response or chunked trailer missing");
        finishCase();
    }

    resetClient(chain);
    sendBytes(false, "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nfirst");
    submitBackendPressure(true);
    sendBytes(false, "held-upload");
    sendBytes(true, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\nstop");
    requireExchangeClosed();
    require(! strstr(sent, "held-upload") && strstr(received, "\r\n\r\nstop"),
            "early response did not cancel a held upload");
    finishCase();

    resetClient(chain);
    sendBytes(false, get_request);
    char informationals[2048] = {0};
    for (unsigned i = 0; i < 33; ++i)
        strcat(informationals, "HTTP/1.1 103 Early Hints\r\n\r\n");
    sendBytes(true, informationals);
    require(! lineIsAlive(client) && strstr(received, "502"), "informational response limit");
    finishCase();
}

static void responseEof(tunnel_chain_t *chain)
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
        sendBytes(false, get_request);
        sendBytes(true, truncated[i]);
        const size_t before = received_len;
        backendEof();
        require(! lineIsAlive(client) && ! closes, "truncated response reflected Finish or survived EOF");
        require(i < 2 ? ! client->aborting && client_finishes == 1 && strstr(received, "502 Bad Gateway") != NULL
                      : client->aborting && ! client_finishes && received_len == before,
                "response truncation mishandled HTTP commitment");
        finishCase();
    }

    const char *complete[] = {ok_response,
                              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                              "HTTP/1.1 200 OK\r\n\r\nok"};
    for (size_t i = 0; i < ARRAY_SIZE(complete); ++i)
    {
        resetClient(chain);
        sendBytes(false, get_request);
        submitClientPressure(true);
        sendBytes(true, complete[i]);
        backendEof();
        require(lineIsAlive(client) && ! received_len && ! client_finishes, "paused response lost at EOF");
        submitClientPressure(false);
        require(! lineIsAlive(client) && ! client->aborting && client_finishes == 1 && ! closes &&
                    received_len == received_at_finish && ! strstr(received, "502") &&
                    strstr(received, i == 1 ? "2\r\nok\r\n0\r\n\r\n" : "\r\n\r\nok"),
                "Resume lost the remaining response or allowed an early Finish");
        finishCase();
    }

    resetClient(chain);
    sendBytes(false, get_request);
    close_on = 3;
    backendEof();
    require(! lineIsAlive(client) && client_writes == 1 && strstr(received, "502 Bad Gateway") && ! closes,
            "closing from the failure response returned to a retired backend");
    finishCase();
}

static void openRelay(tunnel_chain_t *chain)
{
    resetClient(chain);
    sendBytes(false, connect_request);
    require(! stringCompare(received, connect_success) && backend == next && ! request_writes, "missing CONNECT relay");
    received_len = 0;
    received[0]  = 0;
}

static void relayGate(bool down, bool blocked)
{
    if (blocked)
        twfParkPayload(&relay_gates[down], down ? prev : next, client, ! down);
    else
        twfReleasePayload(&relay_gates[down]);
    settleServer();
}

typedef struct
{
    bool        down;
    const char *bytes;
} relay_input_t;

static void submitRelayInput(void *userdata)
{
    const relay_input_t *input = userdata;
    sendBytes(input->down, input->bytes);
}

static void parkAtReceiver(bool down, const char *bytes)
{
    relay_input_t input = {down, bytes};
    twfSubmitWhileBusy(&relay_gates[down], down ? prev : next, client, ! down, submitRelayInput, &input);
    settleServer();
}

static void blockedRelay(tunnel_chain_t *chain)
{
    resetClient(chain);
    sendBytes(false, get_request);
    parkAtReceiver(true, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
    require(session()->final_committed && ! client_writes, "a queued final response did not commit");
    backendEof();
    require(! lineIsAlive(client) && client->aborting && ! client_writes && ! client_finishes,
            "a truncated response with a queued final header did not abort");
    finishCase();

    for (unsigned down = 0; down < 2; ++down)
    {
        for (unsigned eof = 0; eof < 2; ++eof)
        {
            openRelay(chain);
            parkAtReceiver(down, "AA");
            sendBytes(down, "BB");
            sendBytes(down, "CC");
            sendBytes(! down, "X");
            require(tunnelReceiverPayloadPending(down ? prev : next, client, ! down) &&
                        ! (down ? received_len : sent_len) && ! stringCompare(down ? sent : received, "X"),
                    "a blocked delivery escaped or blocked the return direction");
            if (eof)
            {
                if (down)
                    backendEof();
                else
                    clientClose();
                require(lineIsAlive(client) && ! client_finishes && ! closes, "Finish overtook relay data");
            }
            relayGate(down, false);
            require(! stringCompare(down ? received : sent, "AABBCC"), "relay lost data through the hard gate");
            if (eof)
                require(! lineIsAlive(client) && ! client->aborting && client_finishes == down && closes == ! down &&
                            (down ? received_at_finish : sent_at_finish) == 6,
                        "relay Finish was reflected or premature");
            finishCase();
        }
    }

    /* A waits at the backend. Its hold leaves an in-flight B inside the
     * proxy and C in dispatch. EOF can cancel A or follow its delivery. */
    for (unsigned first = 0; first < 2; ++first)
    {
        openRelay(chain);
        parkAtReceiver(false, "AA");
        wloopEnterOperation();
        tunnelNextUpstreamPayload(prev, client, makeInput(client, "BB", representation));
        tunnelNextUpstreamPayload(prev, client, makeInput(client, "CC", representation));
        wloopLeaveOperation(getWorkerLoop(0));
        settleServer();
        require(! sent_len && tunnelReceiverPayloadPending(next, client, true) &&
                    tunnelInputBytes(proxy, client, true) == 2 && tunnelReceiverPayloadPending(proxy, client, true),
                "expected a parked upload on each side of the delivered suffix");
        if (first)
        {
            finish_request = true;
            relayGate(false, false);
        }
        else
            backendEof();
        require(! lineIsAlive(client) && ! client->aborting && ! closes && client_finishes == 1 &&
                    ! stringCompare(sent, first ? "AA" : ""),
                "backend EOF stranded a later upload");
        finishCase();
    }

    openRelay(chain);
    parkAtReceiver(false, "obsolete");
    parkAtReceiver(true, "tail");
    backendEof();
    require(lineIsAlive(client) && ! client_finishes && ! received_len, "backend EOF overtook the final reply");
    relayGate(true, false);
    require(! lineIsAlive(client) && ! client->aborting && ! sent_len && ! stringCompare(received, "tail") &&
                received_at_finish == 4 && client_finishes == 1 && ! closes,
            "lost or reflected the final reply");
    finishCase();
}

static const char *parkChunkStream(tunnel_chain_t *chain, bool down, const char *body)
{
    const char *post  = "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: X-Hop\r\n\r\n";
    const char *reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: X-Hop\r\n\r\n";
    resetClient(chain);
    sendBytes(false, down ? get_request : post);
    if (down)
        sendBytes(true, reply);
    const char *start = down ? received + received_len : sent + sent_len;
    parkAtReceiver(down, body);
    require(tunnelReceiverPayloadPending(down ? prev : next, client, ! down) && ! *start,
            "expected the first chunk fragment parked at the receiver");
    return start;
}

static void blockedChunkStream(tunnel_chain_t *chain)
{
    /* A single input can generate many small writes. A busy receiver
     * must keep the suffix in the parser, including across Finish. */
    char body[1024] = {0};
    for (unsigned i = 0; i < 100; ++i)
        strcat(body, "1\r\nx\r\n");
    strcat(body, "0\r\n\r\n");
    for (unsigned down = 0; down < 2; ++down)
    {
        const char *start = parkChunkStream(chain, down, body);
        if (! down)
        {
            /* A transport may need to read credit before it can accept
             * this body. Client departure must release its read hold. */
            wloopEnterOperation();
            tunnelHoldPressure(prev, client, false);
            for (unsigned i = 0; i < 3; ++i)
                tunnelPrevDownstreamPayload(next, client, makeInput(client, "HTTP/1.1 100 Continue\r\n\r\n", 0));
            wloopLeaveOperation(getWorkerLoop(0));
            settleServer();
            require(producerPaused(1) && tunnelReceiverPayloadPending(proxy, client, false), "missing reply pressure");
        }
        (down ? backendEof : clientClose)();
        if (! down)
            require(! producerPaused(1) && ! tunnelInputHeld(proxy, client, false) && ! received_len,
                    "client departure held up backend credit while the upload was draining");
        require(lineIsAlive(client) && ! *start && lineQueuedPayloadCount(client, ! down) <= 1 &&
                    ! lineRunnableEventCount(client),
                "a blocked HTTP receiver accumulated chunk fragments");
        relayGate(down, false);
        require(! lineIsAlive(client) && ! client->aborting && ! stringCompare(start, body) &&
                    client_finishes == down && closes == ! down,
                "unblocking HTTP lost chunk data or Finish");
        finishCase();

        /* Finish cancels the opposite direction. The blocked body still
         * needs its Connection nominations when the trailer becomes readable. */
        start = parkChunkStream(chain, down, "1\r\nx\r\n0\r\nx-hop: forbidden\r\n\r\n");
        (down ? backendEof : clientClose)();
        require(tunnelFinishIsDeferred(proxy, client) && ! *start, "Finish overtook the blocked chunk");
        relayGate(down, false);
        require(! lineIsAlive(client) && client->aborting && ! client_finishes && ! closes && *start &&
                    ! strstr(start, "forbidden") && ! strstr(received, "502"),
                "deferred Finish accepted a nominated trailer or sent a second reply");
        finishCase();

        /* This time the body receiver sees EOF while draining its first
         * accepted fragment. No later fragment may be sent or polled. */
        start = parkChunkStream(chain, down, body);
        tunnelCloseAfterInput(down ? prev : next, client, ! down);
        require(! wloopDeferPending(&getWorker(0)->dispatch.wake) && ! *start,
                "the proxy polled a closed body receiver or released its write early");
        relayGate(down, false);
        require(! lineIsAlive(client) && ! client->aborting && ! stringCompare(start, "1\r\n") &&
                    client_finishes == 1 && closes == 1 &&
                    (down ? received_at_finish == received_len : sent_at_finish == sent_len),
                "the draining receiver lost its last fragment or accepted another");
        finishCase();
    }
}

static void pressureCases(tunnel_chain_t *chain)
{
    /* A large response can pause the client producer even with no
     * upstream bytes left. Only the return write survives backend EOF. */
    resetClient(chain);
    sendBytes(false, get_request);
    relayGate(true, true);
    const size_t n      = hpsSettings(session())->max_pending;
    char        *reply  = memoryAllocate(n + 128);
    int          prefix = stringNPrintf(reply, 128, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", n);
    memorySet(reply + prefix, 'x', n);
    reply[prefix + n] = 0;
    submitBody(true, makeInput(client, reply, 0));
    require(producerPaused(0) && ! received_len, "expected client pressure during the response");
    backendEof();
    require(! producerPaused(0) && ! received_len, "response drain kept its reader from processing credit");
    relayGate(true, false);
    const char *body = strstr(received, "\r\n\r\n");
    require(! lineIsAlive(client) && client_finishes == 1 && body && strlen(body + 4) == n,
            "response drain failed to deliver the complete body before Finish");
    memoryFree(reply);
    finishCase();

    openRelay(chain);
    submitBackendPressure(true);
    submitClientPressure(true);
    sendBytes(false, "upload");
    sendBytes(true, "reply");
    require(producerPaused(0) && producerPaused(1) && ! sent_len && ! received_len,
            "CONNECT ignored receiver pressure");
    submitClientPressure(false);
    require(! stringCompare(received, "reply") && ! sent_len && producerPaused(0) && ! producerPaused(1),
            "client Resume cleared the independent upload hold");
    submitBackendPressure(false);
    require(! stringCompare(sent, "upload") && ! producerPaused(0), "backend Resume stranded the upload");
    finishCase();

    resetClient(chain);
    delay_establishment = true;
    pause_on_init       = true;
    submitClientPressure(true);
    sendBytes(false, "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n");
    const size_t before = sent_len;
    sendBytes(false, "abc");
    require(! establishments && producerPaused(0) && producerPaused(1) && sent_len == before,
            "the backend's startup Pause did not hold later HTTP input");
    submitClientPressure(false);
    require(! producerPaused(1) && sent_len == before, "response Resume unblocked a paused upload");
    submitBackendPressure(false);
    require(! establishments && strstr(sent, "\r\n\r\nabc") && session()->connect_at,
            "pre-Est Resume lost HTTP data or its deadline");
    for (size_t i = 0; i < stringLength(ok_response); ++i)
    {
        char byte[] = {ok_response[i], 0};
        sendBytes(true, byte);
    }
    requireExchangeClosed();
    require(strstr(received, "\r\n\r\nok") != NULL, "fragmented response lost data");
    finishCase();
}

static void finalServerUpload(tunnel_chain_t *chain)
{
    const char *requests[] = {connect_request,
                              "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\n",
                              "POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"};
    const char *bodies[]   = {"abcdef",
                              "abcdef",
                              "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
                              "abc",
                              "3\r\nabc\r\n",
                              "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"};
    for (unsigned mode = 0; mode < ARRAY_SIZE(bodies); ++mode)
    {
        const bool truncate = mode == 3 || mode == 4;
        const bool cancel   = mode == 5;
        resetClient(chain);
        sendBytes(false, requests[mode == 0 ? 0 : mode == 1 || mode == 3 ? 1 : 2]);
        const size_t start = sent_len;
        relayGate(false, true);
        sendBytes(false, bodies[mode]);
        require(sent_len == start, "upload crossed a closed backend gate");
        clientClose();
        if (cancel)
        {
            require(lineIsAlive(client) && ! closes, "lost the pending upload before cancellation");
            tunnelFailLine(next, client);
        }
        else if (lineIsAlive(client))
            submitBackendPressure(true); /* Reopen the gate but keep advisory pressure for the final handoff. */
        settleServer();
        require(! lineIsAlive(client) && client->aborting == (truncate || cancel) && closes == ! (truncate || cancel) &&
                    ! client_finishes,
                "incomplete upload or canceled drain was reported as complete");
        if (! truncate && ! cancel)
            require(sent_len == sent_at_finish && ! stringCompare(sent + start, bodies[mode]),
                    "receiver did not see the complete upload before Finish");
        finishCase();
    }
}

static void callbackCloseCases(tunnel_chain_t *chain)
{
    /* The source can close in response to any startup/control event. */
    for (unsigned event = 2; event <= 5; ++event)
    {
        resetClient(chain);
        close_on = event;
        sendBytes(false, connect_request);
        if (event >= 4)
        {
            submitBackendPressure(true);
            if (event == 5)
                submitBackendPressure(false);
        }
        require(! lineIsAlive(client) && ! client->aborting && ! client_finishes && closes == 1,
                "source close from a callback did not retire the backend once");
        finishCase();
    }

    resetClient(chain);
    refuse   = true;
    close_on = 3;
    sendBytes(false, connect_request);
    require(! lineIsAlive(client) && ! closes && strstr(received, "502"), "error write reflected backend Finish");
    finishCase();
}

static void transparentEntryInit(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamInit(t, l);
    tunnelMakeTransparent(t, l);
}

static void transparentEntry(tunnel_chain_t *chain)
{
    entry->fnInitU = transparentEntryInit;
    tunnelBind(proxy, entry);
    tunnelBind(entry, next);
    openRelay(chain);
    require(tunnelIsTransparentForLine(entry, client), "the initialized helper stayed active");
    sendBytes(false, "after-init");
    require(! stringCompare(sent, "after-init"), "the transparent entry lost a Payload");
    submitClientPressure(true);
    require(producerPaused(1), "the transparent entry lost Pause");
    submitClientPressure(false);
    require(! producerPaused(1), "the transparent entry lost Resume");
    clientClose();
    require(closes == 1 && ! lineIsAlive(client), "the transparent entry lost Finish");
    finishCase();
    useProxy(proxy);
}

static void cachedTimeoutClock(tunnel_chain_t *chain)
{
    wloop_t       *loop     = getWorkerLoop(0);
    hps_tstate_t  *settings = tunnelGetState(proxy);
    const uint64_t start_ms = UINT64_C(5000000000); /* Exercise more than 32 bits. */
    for (unsigned mode = 0; mode < 6; ++mode)
    {
        loop->cur_hrtime = start_ms * 1000 + 789;
        resetClient(chain);
        hps_session_t *s = session();
        require(s->progress_at == start_ms, "Init did not use the cached loop clock");
        /* Installing a timer refreshes the loop clock. Restore the sample
         * before testing admission, progress and deadline equality. */
        loop->cur_hrtime  = start_ms * 1000 + 789;
        uint32_t duration = settings->idle_timeout;
        if (mode == 0)
        {
            sendBytes(false, "GET http://a/ HTTP/1.1\r\nHost:");
            require(s->directions[kHpsUpstream].header_at == start_ms, "missing request header deadline");
            duration = settings->header_timeout;
        }
        else if (mode == 1)
        {
            delay_establishment = true;
            sendBytes(false, get_request);
            require(s->connect_at == start_ms, "missing backend connect deadline");
            duration = settings->connect_timeout;
        }
        else if (mode == 2)
        {
            sendBytes(false, get_request);
            sendBytes(true, "HTTP/1.1 200");
            require(! s->connect_at && s->directions[kHpsDownstream].header_at == start_ms,
                    "missing response header deadline");
            duration = settings->header_timeout;
        }
        else if (mode >= 4)
        {
            delay_establishment = mode == 5;
            sendBytes(false, connect_request);
            require(backend && s->established == (mode == 4) && ! stringCompare(received, connect_success),
                    "the CONNECT deadline gated admission");
            if (mode == 5)
            {
                require(s->connect_at == start_ms, "CONNECT success removed the connect deadline");
                duration = settings->connect_timeout;
            }
        }
        require(s->progress_at == start_ms, "Payload or Est used a different clock");
        loop->cur_hrtime = (start_ms + duration - 1) * 1000 + 999;
        if (mode == 4)
        {
            tunnelPrevDownstreamEst(next, client);
            require(s->progress_at == start_ms && establishments == 2 && client_writes == 1,
                    "repeated Est was suppressed, changed the idle deadline or repeated CONNECT success");
        }
        for (unsigned backwards = 0; backwards < 2; ++backwards)
        {
            loop->cur_time_ms = backwards ? start_ms - 3600000 : start_ms + 3600000;
            fireServerTimer();
            require(lineIsAlive(client), "wall-clock adjustment or rounding expired an early deadline");
        }
        loop->cur_hrtime = (start_ms + duration) * 1000;
        fireServerTimer();
        require(! lineIsAlive(client) && ! backend, "cached monotonic deadline did not expire");
        require(mode >= 4   ? client_writes == 1 && closes == 1
                : mode == 3 ? ! received_len
                            : strstr(received, mode == 0 ? "408" : "504") != NULL,
                "deadline changed HTTP error or CONNECT commitment");
        finishCase();
        wloopUpdateTime(loop);
    }

    resetClient(chain);
    sendBytes(false, get_request);
    sendBytes(true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1");
    const uint64_t before = session()->progress_at;
    loop->cur_hrtime      = (before + 500) * 1000;
    sendBytes(true, "");
    sendBytes(true, "");
    require(session()->progress_at == before, "empty input behind a partial chunk size refreshed idle time");
    sendBytes(true, "0");
    require(session()->progress_at == before + 500, "new chunk input did not refresh idle time");
    loop->cur_hrtime = (session()->progress_at + settings->idle_timeout) * 1000;
    sendBytes(true, "");
    fireServerTimer();
    require(! lineIsAlive(client) && client->aborting, "empty response input prevented idle expiry");
    finishCase();
    wloopUpdateTime(loop);

    for (unsigned down = 0; down < 2; ++down)
    {
        openRelay(chain);
        (down ? submitClientPressure : submitBackendPressure)(true);
        sendBytes(down, "held");
        require(! received_len && ! sent_len, "raw suffix crossed Pause");
        loop->cur_hrtime = (session()->progress_at + settings->idle_timeout) * 1000;
        fireServerTimer();
        require(! lineIsAlive(client) && client->aborting && ! client_finishes && ! closes && aborted_endpoints == 2,
                "timeout reported a clean end after losing a private relay suffix");
        finishCase();
        wloopUpdateTime(loop);
    }
}

#ifdef HPS_CLOCK_TEST
static void openingDeadline(tunnel_chain_t *chain)
{
    twfSetTimeMS(twfRealTimeMS());
    resetClient(chain);
    delay_establishment = true;
    submitClientPressure(true);
    sendBytes(false, get_request);
    require(tunnelTryRejectOpen(backend, client, kLineFailureConnectTimeout, 0), "opening refusal did not start");
    settleServer();
    require(lineHasCloseDeadline(client) && ! backend && ! client_writes, "missing opening refusal deadline");
    twfSetTimeMS(twfCloseDeadlineMS(client));
    submitClientPressure(false);
    require(! lineIsAlive(client) && client->aborting && ! client_writes && ! client_finishes && aborted_endpoints == 1,
            "opening refusal outlived its original close deadline");
    finishCase();
    twfSetTimeMS(0);
    wloopUpdateTime(getWorkerLoop(0));
}

static void relayDeadline(tunnel_chain_t *chain)
{
    for (unsigned down = 0; down < 2; ++down)
        for (unsigned late = 0; late < 2; ++late)
        {
            twfSetTimeMS(twfRealTimeMS());
            openRelay(chain);
            parkAtReceiver(down, "final");
            if (down)
                backendEof();
            else
                clientClose();
            require(lineIsAlive(client) && lineHasCloseDeadline(client) && ! lineRunnableEventCount(client) &&
                        tunnelReceiverPayloadPending(down ? prev : next, client, ! down),
                    "expected an ordered Finish behind the last relay handoff");
            twfSetTimeMS(twfCloseDeadlineMS(client) - 1 + late);
            relayGate(down, false);
            require(! lineIsAlive(client) && client->aborting == late && aborted_endpoints == late &&
                        ! stringCompare(down ? received : sent, late ? "" : "final") && closes == (! down && ! late) &&
                        client_finishes == (down && ! late),
                    "the last relay delivery ignored its original close deadline");
            finishCase();
            twfSetTimeMS(0);
            wloopUpdateTime(getWorkerLoop(0));
        }
}
#endif

static void workerShutdown(tunnel_chain_t *chain)
{
    wloop_t *loop = getWorkerLoop(0);
    openRelay(chain);
    parkAtReceiver(false, "queued");
    require(twfComponentTimers(loop) == 1 && tunnelReceiverPayloadPending(next, client, true),
            "shutdown did not start with live proxy work");
    require(wloopRequestQuiesce(loop), "could not request shutdown");
    wloopBeginQuiesce(loop);
    tunnelNextUpstreamPayload(prev, client, makeInput(client, "late", representation));
    tunnelDispatchQuiesce(getCurrentWorker());
    require(! twfComponentTimers(loop) && lineIsAlive(client) && ! sent_len,
            "quiescence left a timer, admitted work or closed the borrowed line");
    wloopQuiesceNormalWork(loop);
    tunnelFailLine(prev, client);
    tunnelDispatchDrain(getCurrentWorker());
    require(! lineIsAlive(client) && client->aborting && aborted_endpoints == 2 && ! sent_len && ! closes &&
                ! client_finishes,
            "worker drain delivered parked input or emitted normal Finish");
    finishCase();
}

static void runSuite(uint32_t large_size, uint32_t splice_limit)
{
    GSTATE.flag_initialized      = true;
    GSTATE.line_close_timeout_ms = 600000;
    GSTATE.workers_count         = 1;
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
    GSTATE.workers               = &worker;
    atomicStoreExplicit(&loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    testWorkerBindWID(0);
    node_t node = {.type               = (char *) "HttpProxyServer",
                   .next               = (char *) "out",
                   .hash_next          = 1,
                   .node_settings_json = cJSON_Parse("{\"no-auth\":true}")};
    proxy       = httpproxyserverTunnelCreate(&node);
    local_proxy = localConfig("{\"users\":[{\"username\":\"alice\",\"password\":\"one\"},"
                              "{\"username\":\"bob\",\"password\":\"two\"}]}",
                              true);
    prev        = tunnelCreate(NULL, 0, 0);
    next        = tunnelCreate(NULL, 0, 0);
    fallback    = tunnelCreate(NULL, 0, 0);
    entry       = tunnelCreate(NULL, 0, 0);
    require(proxy && local_proxy && prev && next && fallback && entry, "proxy fixture construction");
    useProxy(proxy);
    prev->fnFinishD  = previousFinish;
    prev->fnEstD     = previousEst;
    prev->fnPayloadD = previousPayload;

    prev->onLineCleanup      = endpointCleanup;
    tunnel_t *destinations[] = {next, fallback};
    for (size_t i = 0; i < ARRAY_SIZE(destinations); ++i)
    {
        tunnel_t *t   = destinations[i];
        t->fnInitU    = backendInit;
        t->fnFinishU  = backendFinish;
        t->fnPayloadU = backendPayload;

        t->onLineCleanup = endpointCleanup;
    }
    tunnel_t       *path[] = {prev, proxy, next, fallback, entry, local_proxy};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice = WW_HAVE_SPLICE;
    refuseDatagram(chain);
    singleExchange(chain);
    httpStartupCases(chain);
    openingFailureCases(chain);
    connectAdmissionCases(chain);
    httpBodyCases(chain);
    responseEof(chain);
    blockedRelay(chain);
    blockedChunkStream(chain);
    pressureCases(chain);
    finalServerUpload(chain);
    callbackCloseCases(chain);
    transparentEntry(chain);
    cachedTimeoutClock(chain);
#ifdef HPS_CLOCK_TEST
    openingDeadline(chain);
    relayDeadline(chain);
#endif
    testAuthAndFallback(chain);
    runServerBufferCases(chain);
    workerShutdown(chain);
    twfChainDestroy(chain);
    httpproxyserverTunnelDestroy(proxy, wwLifecycleProcessShutdown());
    httpproxyserverTunnelDestroy(local_proxy, wwLifecycleProcessShutdown());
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
