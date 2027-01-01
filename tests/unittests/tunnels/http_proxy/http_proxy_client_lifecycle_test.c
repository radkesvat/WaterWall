/*
 * Covers: http proxy client lifecycle; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: configuration, startup, combinedPressure, connectParserRetirement, framing, reentry, directBuffers,
 * ordinaryReadPreferences, limitsAndTimers and Linux request timer refusal
 * CTest: waterwall.http_proxy_client_dns_unit; waterwall.http_proxy_client_lifecycle_unit;
 * waterwall.http_proxy_client_no_splice_unit
 */
#include "HttpProxyClient/interface.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/splice_inventory.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "HttpProxyClient/internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wevent.h"
#include "wloop_internal.h"
#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

static tunnel_t       *proxy, *prev, *next, *entry;
static bool            defer_start;
static unsigned        next_inits;
static line_t         *line;
static tunnel_chain_t *chain;
static node_t          node;
static char            sent[4 * 1024 * 1024], received[4 * 1024 * 1024];
static size_t          sent_length, received_length;
static unsigned        writes, finishes, established, previous_finishes, representation;
static uintptr_t       last_up, last_down, second_up;
static size_t          second_up_headroom, last_down_headroom;
static bool            in_init, init_est, init_pause, init_resume, init_finish, source_in_est, rewrite_target;
static unsigned        on_write, write_action, on_receive, receive_action, close_signal;
static bool            request_stop_in_init;
static const char     *early_response;

static bool close_source, close_next;

/* This fixture owns the loop and the source. Never run another iteration
 * from a flow callback, including the test's reentry actions. */
static void settleClient(void)
{
    worker_t *worker = getWorker(0);
    if (worker->dispatch.active || worker->dispatch.driving)
        return;
    wloop_t *loop = worker->loop;
    for (unsigned i = 0; ! list_empty(&loop->deferred) || ! list_empty(&loop->deferred_ready); ++i)
        require(i < 256 && wloopProcessEvents(loop, 0) >= 0, "proxy client replay did not settle");
}

static bool check_connect_retirement;
static void requireParsingRetired(void)
{
    if (! check_connect_retirement)
        return;
    hpc_lstate_t *ls = lineGetState(line, proxy);
    if (! ls->accepted)
        return;
    require(! ls->trailer_names && ! ls->header_scanned, "accepted CONNECT retained response parsing state");
    require(tunnelWakePending(&ls->timer), "CONNECT parsing retirement canceled the idle/drain timer");
}
// A source delivery can be larger than any one outgoing proxy frame.
static sbuf_t *sourceBuffer(size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(line);
    return bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
}

static sbuf_t *input(const void *bytes, size_t length)
{
#if WW_HAVE_SPLICE
    if (representation && length && length <= 4096)
    {
        sbuf_t *b = bufferpoolGetSpliceBuffer(lineGetBufferPool(line));
        require(b != NULL, "pipe allocation");
        size_t prefix = representation == 2 ? min(length, (size_t) 3) : 0;
        size_t body   = length - prefix;
        if (body)
        {
            ssize_t n = write(sbufSpliceMetadata(b).pipefd[1], (const char *) bytes + prefix, body);
            require(n == (ssize_t) body, "real pipe write");
        }
        b->capacity = b->initial_headroom + (uint32_t) body;
        b->len      = (uint32_t) body;
        if (prefix)
        {
            sbufShiftLeft(b, (uint32_t) prefix);
            memoryCopy(sbufGetMutablePtr(b), bytes, prefix);
        }
        return b;
    }
#endif
    sbuf_t *b = sourceBuffer(length);
    require(b != NULL, "ordinary allocation");
    memoryCopy(sbufGetMutablePtr(b), bytes, length);
    sbufSetLength(b, (uint32_t) length);
    return b;
}
static void sourceClose(void);
static bool sourcePaused(void)
{
    return tunnelConsumerPaused(prev, line, true);
}

static void sendn(bool down, const void *bytes, size_t length)
{
    require(lineIsAlive(line), "send after death in fixture");
    sbuf_t *b = input(bytes, length);
    if (down)
        tunnelDownstreamPayload(proxy, line, b);
    else
        tunnelUpstreamPayload(entry, line, b);
    settleClient();
    if (close_signal == 3 && lineCanStartWork(line, prev) && ! sourcePaused())
    {
        close_signal = 0;
        requireParsingRetired();
        sourceClose();
    }
}
static void sendText(bool down, const char *bytes)
{
    sendn(down, bytes, stringLength(bytes));
}
static void sourceClose(void)
{
    tunnelCloseFrom(prev, line);
    settleClient();
}
static void previousFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == line, "finish exact line");
    ++previous_finishes;
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == line, "next finish identity");
    ++finishes;
}
static void previousEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    if (close_source)
    {
        close_source = false;
        sourceClose();
        return;
    }
    ++established;
    if (close_signal == 1)
    {
        close_signal = 0;
        sourceClose();
        return;
    }
    if (source_in_est)
        sendText(false, "early");
}
static void action(tunnel_t *owner, unsigned which)
{
    if (which == 14)
    {
        /* The busy proxy cannot receive this input inline. The queue
         * refusal must close admission before the next replayed write. */
        sbuf_t *overflow = bufferpoolGetBestFit(lineGetBufferPool(line), kLinePayloadLimit, 0);
        sbufSetLength(overflow, 1);
        tunnelNextUpstreamPayload(prev, line, overflow);
        require(! lineCanStartWork(line, proxy), "same-direction refusal left input admission open");
    }
    if (which == 13)
    {
        for (unsigned i = 0; i < 130; ++i)
            tunnelPrevDownstreamEst(owner, line);
        tunnelHoldUpstreamInput(owner, line);
    }
    if (which == 12)
        tunnelReleaseUpstreamInput(next, line);
    if (which == 1)
        sendText(false, "new");
    if (which == 2)
        tunnelHoldPressure(next, line, true);
    if (which == 3)
    {
        tunnelHoldPressure(next, line, true);
        tunnelReleaseUpstreamInput(next, line);
        sendText(false, "new");
    }
    /* Reach the other endpoint through a control delivery. Its own
     * handler initiates close and earlier accepted data stays ordered. */
    if (which == 4)
    {
        if (owner == prev)
            sourceClose();
        else
        {
            close_source = true;
            tunnelDownstreamEst(prev, line);
        }
    }
    if (which == 5)
    {
        if (owner == next)
            tunnelCloseFrom(next, line);
        else
        {
            close_next = true;
            sbuf_t *marker = sourceBuffer(1);
            sbufSetLength(marker, 1);
            sbufWrite(marker, "!", 1);
            tunnelUpstreamPayload(next, line, marker);
        }
    }
    if (which == 6)
        sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokTAIL");
    if (which == 7)
    {
        sendText(false, "new");
        tunnelHoldPressure(next, line, true);
    }
    if (which == 8)
        sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    if (which == 9)
        sendText(true, "new");
    if (which == 10)
    {
        tunnelHoldPressure(prev, line, false);
        sendText(true, "new");
    }
    if (which == 11)
    {
        tunnelHoldPressure(next, line, true);
        tunnelReleaseUpstreamInput(next, line);
        tunnelDownstreamEst(proxy, line);
        sendText(true, "ignored");
        tunnelCloseFrom(next, line);
    }
}
static input_result_t nextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    requireParsingRetired();
    if (close_next && ! sbufIsSplice(b) && sbufGetLength(b) == 1 && *sbufGetRawPtr(b) == '!')
    {
        close_next = false;
        lineReuseBuffer(l, b);
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    discard t;
    require(! in_init, "header/body entered unfinished Init");
    require(l == line, "upload identity");
    require(tunnelStreamBufferFits(b), "proxy upload exceeded the stream handoff limit");
    size_t n = sbufGetLength(b);
    require(n < sizeof(sent) - sent_length, "capture capacity");
    last_up = (uintptr_t) b;
    if (writes == 1)
    {
        second_up          = last_up;
        second_up_headroom = sbufGetHeadroom(b);
    }
    sbufReadRangeToMemory(b, sent + sent_length, (uint32_t) n);
    sent_length += n;
    sent[sent_length] = 0;
    lineReuseBuffer(l, b);
    ++writes;
    if (writes == 2 && early_response)
    {
        /* Queue both events at the busy proxy, response first. */
        sendText(true, early_response);
        sendText(false, "late");
    }
    if (writes == on_write)
    {
        unsigned selected = write_action;
        on_write          = 0;
        action(t, selected);
    }
    return kInputReady;
}
static input_result_t previousPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    requireParsingRetired();
    discard t;
    size_t  n = sbufGetLength(b);
    require(n < sizeof(received) - received_length, "receive capacity");
    last_down          = (uintptr_t) b;
    last_down_headroom = sbufGetHeadroom(b);
    sbufReadRangeToMemory(b, received + received_length, (uint32_t) n);
    received_length += n;
    received[received_length] = 0;
    lineReuseBuffer(l, b);
    if (on_receive)
    {
        unsigned selected = receive_action;
        on_receive        = 0;
        action(t, selected);
    }
    return kInputReady;
}
static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    ++next_inits;
    in_init = true;
    if (rewrite_target)
    {
        require(addresscontextSetIpAddress(lineGetDestinationAddressContext(l), "127.0.0.9"), "rewrite target");
        lineGetDestinationAddressContext(l)->port = 9999;
    }
    if (init_est)
    {
        tunnelDownstreamEst(proxy, l);
        if (! lineIsAlive(l))
        {
            in_init = false;
            return;
        }
        tunnelDownstreamEst(proxy, l);
    }
    if (init_pause)
        tunnelHoldPressure(next, l, true);
    if (! lineIsAlive(l))
    {
        in_init = false;
        return;
    }
    if (init_resume)
        tunnelReleaseUpstreamInput(next, l);
    if (init_finish)
        tunnelCloseFrom(t, l);
    if (request_stop_in_init)
        require(wloopRequestQuiesce(getWorkerLoop(0)), "request worker stop inside Init");
    in_init = false;
}
static tunnel_t *config(const char *settings)
{
    node_t candidate = {.name               = (char *) "client",
                        .type               = (char *) "HttpProxyClient",
                        .next               = (char *) "out",
                        .hash_next          = 1,
                        .node_settings_json = cJSON_Parse(settings)};
    require(candidate.node_settings_json != NULL, "fixture JSON");
    tunnel_t *t = httpproxyclientTunnelCreate(&candidate);
    cJSON_Delete(candidate.node_settings_json);
    return t;
}
static void openLine(const char *settings)
{
    node  = (node_t) {.name                  = (char *) "client",
                      .type                  = (char *) "HttpProxyClient",
                      .required_padding_left = kHpcRequiredPaddingLeft,
                      .next                  = (char *) "out",
                      .hash_next             = 1,
                      .node_settings_json    = cJSON_Parse(settings)};
    proxy = httpproxyclientTunnelCreate(&node);
    require(proxy != NULL, "create valid client");
    prev             = tunnelCreate(NULL, 0, 0);
    next             = tunnelCreate(NULL, 0, 0);
    hpc_tstate_t *ts = tunnelGetState(proxy);
    entry            = ts->domain_resolver.instance ? ts->domain_resolver.instance : proxy;
    tunnelBind(prev, entry);
    if (entry != proxy)
        tunnelBind(entry, proxy);
    tunnelBind(proxy, next);
    prev->fnFinishD             = previousFinish;
    prev->fnEstD                = previousEst;
    prev->fnPayloadD            = previousPayload;

    next->fnInitU               = nextInit;
    next->fnFinishU             = nextFinish;
    next->fnPayloadU            = nextPayload;

    tunnel_t *direct[]          = {prev, proxy, next};
    tunnel_t *resolved[]        = {prev, entry, proxy, next};
    chain                       = entry == proxy ? twfChainCreate(direct, ARRAY_SIZE(direct), false)
                                                 : twfChainCreate(resolved, ARRAY_SIZE(resolved), false);
    chain->supports_splice      = WW_HAVE_SPLICE;
    line                        = twfObservedLine(prev);
    close_next = close_source = false;
    require(addresscontextSetIpAddress(lineGetDestinationAddressContext(line), "::1"), "dynamic origin");
    lineGetDestinationAddressContext(line)->port = 443;
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    sent_length = received_length = 0;
    sent[0] = received[0] = 0;
    writes = finishes = previous_finishes = established = next_inits = 0;
    last_up = last_down = second_up = 0;
    if (! defer_start)
    {
        tunnelNextUpstreamInit(prev, line);
        settleClient();
        if (close_signal == 2 && sourcePaused())
            sourceClose();
    }
    require(! linePrefersOrdinaryReadUpstream(line) && ! linePrefersOrdinaryReadDownstream(line),
            "client selected ordinary reads instead of retaining its direct body paths");
}
static void closeLine(void)
{
    if (lineIsAlive(line))
        sourceClose();
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    httpproxyclientTunnelDestroy(proxy, wwLifecycleProcessShutdown());
    tunnelDestroy(prev);
    tunnelDestroy(next);

    cJSON_Delete(node.node_settings_json);
    init_est = init_pause = init_resume = init_finish = source_in_est = rewrite_target = false;
    request_stop_in_init                                                               = false;
    on_write = write_action = on_receive = receive_action = close_signal = 0;
}

static void pinnedDestinationNextInit(tunnel_t *t, line_t *l)
{
    const address_context_t *dest = lineGetDestinationAddressContext(l);
    require(! addresscontextDestinationIsPinned(dest), "CONNECT leaked its destination pin to the outer connector");
    require(addresscontextIsResolverDns(dest), "CONNECT erased the logical resolver origin");
    require(dest->port == 5353 && addresscontextClassifyTransport(dest) == kAddressContextTransportTcp,
            "CONNECT changed the pinned port or transport");
    nextInit(t, l);
}

static void pinnedDestinations(void)
{
    testCaseSet("CONNECT consumes pinned logical destinations before outer Init");
    for (unsigned resolve = 0; resolve < 2; ++resolve)
        for (unsigned selectors = 0; selectors < 4; ++selectors)
            for (unsigned family = 0; family < 2; ++family)
            {
                char settings[512];
                stringNPrintf(settings,
                              sizeof(settings),
                              "{\"target-address\":\"%s\",\"port\":%s,\"dns-behaviour\":{\"resolve\":%s},"
                              "\"username\":\"fixture\",\"password\":\"secret\"}",
                              selectors & 1U ? "dest_context->address" : "must-not-resolve.test",
                              selectors & 2U ? "\"dest_context->port\"" : "443",
                              resolve ? "true" : "false");
                defer_start = true;
                openLine(settings);
                defer_start             = false;
                address_context_t *dest = lineGetDestinationAddressContext(line);
                require(addresscontextSetIpAddressPortProtocol(
                            dest, family ? "2001:db8::53" : "192.0.2.53", 5353, IP_PROTO_TCP),
                        "pinned DNS destination setup");
                addresscontextSetResolverDns(dest, true);
                addresscontextSetDestinationPinned(dest, true);
                next->fnInitU  = pinnedDestinationNextInit;
                rewrite_target = true;
                tunnelUpstreamInit(entry, line);
                char        expected[256];
                const char *authority = family ? "[2001:db8::53]:5353" : "192.0.2.53:5353";
                stringNPrintf(expected,
                              sizeof(expected),
                              "CONNECT %s HTTP/1.1\r\nHost: %s\r\n"
                              "Proxy-Authorization: Basic Zml4dHVyZTpzZWNyZXQ=\r\n\r\n",
                              authority,
                              authority);
                require(next_inits == 1 && writes == 1 && strcmp(sent, expected) == 0,
                        "CONNECT did not preserve pinned authority across configured selectors and outer Init");
                require(dest->port == 9999 && ! addresscontextIsResolverDns(dest),
                        "outer endpoint did not replace the independent proxy context");
                closeLine();
            }
}
static const char *connect_settings = "{\"target-address\":\"origin.test\",\"port\":443}";
static const char *chunk_settings   = "{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80}";
static const char *fixed_settings =
    "{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80,\"body-mode\":\"fixed\",\"content-length\":6}";
static const char *get_settings =
    "{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80,\"method\":\"GET\",\"body-mode\":\"none\"}";
static const char authenticated_settings[] =
    "{\"target-address\":\"dest_context->address\",\"port\":\"dest_context->port\","
    "\"username\":\"u\",\"password\":\"p:p\"}";
static const char authenticated_request[] =
    "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\nProxy-Authorization: Basic dTpwOnA=\r\n\r\n";

#ifdef HPC_TIMER_TEST
/* Observe the request while Init owns it. Refuse only the timer immediately
 * following construction so WW can still arm its own close deadline. */
static bool          refuse_request_timer;
static const sbuf_t *unsent_request;

sbuf_t *__real_hpcBuildRequest(tunnel_t *t, line_t *l);
sbuf_t *__wrap_hpcBuildRequest(tunnel_t *t, line_t *l);
sbuf_t *__wrap_hpcBuildRequest(tunnel_t *t, line_t *l)
{
    sbuf_t *request = __real_hpcBuildRequest(t, l);
    if (refuse_request_timer)
    {
        require(t == proxy && l == line && request && ! sbufIsSplice(request) &&
                    sbufGetLength(request) == sizeof(authenticated_request) - 1 &&
                    memoryEqual(sbufGetRawPtr(request), authenticated_request, sizeof(authenticated_request) - 1),
                "expected the complete authenticated CONNECT request before timer registration");
        unsent_request = request;
    }
    return request;
}

wtimer_t *__real_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb callback, uint32_t timeout_ms, uint32_t repeat)
{
    if (refuse_request_timer && unsent_request)
    {
        refuse_request_timer = false;
        return NULL;
    }
    return __real_wtimerAdd(loop, callback, timeout_ms, repeat);
}

void __real_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer)
{
    if (unsent_request && buffer == unsent_request)
    {
        require(! refuse_request_timer && pool == lineGetBufferPool(line) &&
                    sbufGetLength(buffer) == sizeof(authenticated_request) - 1,
                "unexpected request recycle");
        for (size_t i = 0; i < sizeof(authenticated_request) - 1; ++i)
            require(sbufGetRawPtr(buffer)[i] == 0, "unsent CONNECT credentials survived timer refusal");
        unsent_request = NULL;
    }
    __real_bufferpoolReuseBuffer(pool, buffer);
}

static void requestTimerRefusal(void)
{
    testCaseSet("HttpProxyClient releases the unsent request when timer registration fails");
    refuse_request_timer = true;
    openLine(authenticated_settings);
    require(! refuse_request_timer && ! unsent_request, "timer refusal did not release the request");
    require(! lineIsAlive(line) && ! line->aborting && previous_finishes == 1 && ! next_inits && ! writes &&
                ! twfComponentTimers(getWorkerLoop(0)),
            "timer refusal opened the transport, retained a timer or failed to finish the source");
    closeLine();
}
#endif

static void configuration(void)
{
    const char *bad[] = {
        "{}",
        "{\"target-address\":\"x\",\"port\":0}",
        "{\"target-address\":\"x\",\"port\":65536}",
        "{\"target-address\":\"x\",\"port\":80.5}",
        "{\"target-address\":\"x\",\"port\":80,\"port\":81}",
        "{\"target-address\":\"x\",\"port\":80,\"mode\":\"auto\"}",
        "{\"target-address\":\"x\",\"port\":80,\"path\":\"/\"}",
        "{\"target-address\":\"x\",\"port\":80,\"username\":\"u\"}",
        "{\"target-address\":\"a@b\",\"port\":80}",
        "{\"target-address\":\"x\",\"port\":80,\"headers\":{\"hOsT\":\"x\"}}",
        "{\"target-address\":\"x\",\"port\":80,\"headers\":{\"X\":\"a\",\"x\":\"b\"}}",
        "{\"target-address\":\"x\",\"port\":80,\"headers\":{\"X\":\"a\\r\\nb\"}}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"content-length\":1}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"body-mode\":\"fixed\"}",
        ("{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"body-mode\":\"fixed\",\"content-"
         "length\":9007199254740992}"),
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"method\":\"HEAD\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"path\":\"/%zz\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"path\":\"/#fragment\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"connect-response-timeout-ms\":1}",
        "{\"target-address\":\"x\",\"port\":80,\"http-version\":\"1.1\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"dns-behaviour\":{\"resolve\":true}}",
        "{\"target-address\":\"x\",\"port\":80,\"dns-behaviour\":{\"resolve\":true,\"mode\":\"chain\",\"servers\":["
        "\"127.0.0.1:53\"]}}",
        "{\"target-address\":\"x\",\"port\":80,\"domain-strategy\":\"do-not-resolve-domains\",\"dns-behaviour\":{"
        "\"resolve\":false}}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
        require(config(bad[i]) == NULL, bad[i]);
    openLine("{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80,"
             "\"dns-behaviour\":{\"resolve\":false}}");
    require(strstr(sent, "POST http://origin.test:80/ HTTP/1.1\r\n") != NULL, "disabled HTTP policy changed authority");
    closeLine();
    rewrite_target = true;
    openLine(authenticated_settings);
    require(! stringCompare(sent, authenticated_request), "immutable dynamic target/auth bytes");
    require(lineGetUserAuthCount(line) == 0, "proxy credentials became user identity");
    closeLine();

    /* A valid configured field can overflow the complete request only
     * after the dynamic authority is known. Never send a partial header. */
    const char wire[] = "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\nX: \r\n\r\n";
    char       field[1024], settings[1280];
    memorySet(field, 'x', sizeof(field));
    for (unsigned extra = 0; extra <= 1; ++extra)
    {
        stringNPrintf(settings,
                      sizeof(settings),
                      "{\"target-address\":\"dest_context->address\",\"port\":443,\"max-header-bytes\":1024,"
                      "\"headers\":{\"X\":\"%.*s\"}}",
                      (int) (1024 - (sizeof(wire) - 1) + extra),
                      field);
        openLine(settings);
        if (extra)
            require(! lineIsAlive(line) && previous_finishes == 1 && ! next_inits && ! writes &&
                        ! twfComponentTimers(getWorkerLoop(0)),
                    "oversized generated request reached the transport or retained a timer");
        else
            require(writes == 1 && sent_length == 1024, "exact-fit generated request was rejected or truncated");
        closeLine();
    }

    openLine("{\"mode\":\"http\",\"target-address\":\"127.0.0.1\",\"port\":80,\"path\":\"/"
             "a%2Fb?q=%23\",\"body-mode\":\"fixed\",\"content-length\":0,\"headers\":{\"Authorization\":\"origin\"}}");
    require(strstr(sent, "POST http://127.0.0.1:80/a%2Fb?q=%23 HTTP/1.1\r\n") &&
                strstr(sent, "Content-Length: 0\r\n") && strstr(sent, "Authorization: origin\r\n"),
            "HTTP request wire");
    sendText(false, "x");
    require(! lineIsAlive(line), "fixed zero accepted payload");
    closeLine();
    node_t metadata = nodeHttpProxyClientGet();
    require(metadata.required_padding_left == 10 && (metadata.flags & kNodeFlagSupportsSplice), "capability/padding");
    memoryFree(metadata.type);
}
static void startup(void)
{
    openLine(connect_settings);
    require(writes == 1 && established == 0, "immediate header requires neither input nor Est");
    sendText(false, "early");
    require(writes == 1 && sourcePaused(), "CONNECT early upload escaped");
    tunnelDownstreamEst(proxy, line);
    tunnelDownstreamEst(proxy, line);
    require(established == 2, "repeated Est was suppressed");
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: bad\r\nTransfer-Encoding: gzip\r\n\r\nreply");
    require(writes == 2 && strstr(sent, "\r\n\r\nearly") && ! stringCompare(received, "reply") && ! sourcePaused(),
            "CONNECT transition");
    closeLine();
    init_est = source_in_est = init_pause = true;
    openLine(chunk_settings);
    require(writes == 5 && established == 2 && strstr(sent, "\r\n\r\n5\r\nearly\r\n5\r\nearly\r\n"),
            "advisory Pause delayed Init header or repeated Est input escaped FIFO");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelHoldPressure(next, line, true);
        tunnelHoldPressure(prev, line, false);
    }
    require(sourcePaused() && tunnelConsumerPaused(next, line, false), "holds did not cross the relay");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelReleaseUpstreamInput(next, line);
        tunnelReleaseDownstreamInput(prev, line);
    }
    require(! sourcePaused() && ! tunnelConsumerPaused(next, line, false) && writes == 5,
            "repeated holds or releases changed the relay state");
    closeLine();
    init_pause = init_resume = true;
    openLine(connect_settings);
    require(writes == 1, "nested Resume lost immediate header");
    closeLine();
    init_finish = true;
    openLine(connect_settings);
    require(! lineIsAlive(line) && writes == 0 && finishes == 0, "Init Finish reflected");
    closeLine();
    on_write     = 1;
    write_action = 6;
    openLine(get_settings);
    require(! lineIsAlive(line) && ! stringCompare(received, "ok") && finishes == 1,
            "synchronous header response close");
    closeLine();
    on_write     = 1;
    write_action = 1;
    openLine(chunk_settings);
    require(writes == 3 && strstr(sent, "\r\n\r\n3\r\nnew\r\n"), "nested header upload order");
    closeLine();
}
static void combinedPressure(void)
{
    for (unsigned external_first = 0; external_first < 2; ++external_first)
    {
        openLine(connect_settings);
        hpc_lstate_t *ls = lineGetState(line, proxy);
        sendText(false, "old");
        require(sourcePaused() && tunnelReceiverPayloadPending(proxy, line, true) && ! ls->accepted && writes == 1,
                "CONNECT did not hold the source while waiting for acceptance");
        for (unsigned repeat = 0; repeat < 2; ++repeat)
            tunnelHoldPressure(next, line, true);
        if (external_first)
            for (unsigned repeat = 0; repeat < 2; ++repeat)
                tunnelReleaseUpstreamInput(next, line);
        sendText(false, "new");
        require(sourcePaused() && writes == 1,
                "external notifications released CONNECT's local hold or repeated its Pause");
        sendText(true, "HTTP/1.1 200 OK\r\n\r\nreply");
        require(ls->accepted && ! stringCompare(received, "reply"), "upload pressure blocked the reply");
        if (! external_first)
        {
            require(sourcePaused() && writes == 1 && tunnelReceiverPayloadPending(proxy, line, true),
                    "protocol completion released the external hold or its blocked uploads");
            tunnelReleaseUpstreamInput(next, line);
        }
        require(! sourcePaused() && ! tunnelPayloadPending(line, true) && strstr(sent, "\r\n\r\noldnew"),
                "last hold did not release the source after the ordered uploads");
        closeLine();
    }

    openLine(connect_settings);
    tunnelReleaseUpstreamInput(next, line);
    require(sourcePaused(), "an idle release cleared the CONNECT hold");
    sendText(false, "old");
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nreply");
    require(! sourcePaused(), "CONNECT replay retained its local hold");
    tunnelHoldPressure(next, line, true);
    sendText(false, "resume");
    require(sourcePaused() && strstr(sent, "\r\n\r\noldresume"),
            "admitted input lost order across a new consumer hold");
    tunnelReleaseUpstreamInput(next, line);
    require(! sourcePaused(), "external hold did not release");
    closeLine();
}
typedef struct
{
    unsigned entered, delivered, canceled;
} upload_count_t;

static delivery_result_t commitUpload(void *userdata)
{
    upload_count_t *count = userdata;
    ++count->entered;
    return kDeliveryAccept;
}

static void settleUpload(void *userdata, bool delivered)
{
    upload_count_t *count = userdata;
    if (delivered)
        ++count->delivered;
    else
        ++count->canceled;
}

static void blockedUpload(void)
{
    for (unsigned outcome = 0; outcome < 4; ++outcome)
    {
        openLine(connect_settings);
        hpc_lstate_t  *ls     = lineGetState(line, proxy);
        const uint64_t before = ls->progress_at;
        getWorkerLoop(0)->cur_hrtime += 1000000;
        upload_count_t                  count = {0};
        const tunnel_payload_delivery_t trace = {.context = &count, .commit = commitUpload, .settle = settleUpload};
        require(tunnelSubmitPayload(prev, line, true, input("one", 3), NULL, &trace) == kTunnelPayloadQueued &&
                    tunnelSubmitPayload(prev, line, true, input("", 0), NULL, &trace) == kTunnelPayloadQueued &&
                    tunnelSubmitPayload(prev, line, true, input("two", 3), NULL, &trace) == kTunnelPayloadQueued,
                "blocked inputs did not transfer to the dispatcher");
        require(! count.entered && ! count.delivered && ! count.canceled && writes == 1 && ls->progress_at == before &&
                    ! tunnelDispatchHasRunnableEntries(line) && tunnelReceiverPayloadPending(proxy, line, true),
                "blocked input entered the upload handler, moved idle time or caused a retry");
        if (! outcome || outcome == 3)
        {
            if (outcome == 3)
            {
                tunnelHoldPressure(next, line, true);
                sourceClose();
                require(! lineCanStartWork(line, prev) && lineCanStartWork(line, proxy) && lineHasCloseDeadline(line) &&
                            ! lineRunnableEventCount(line) && line->backlog_count == 4 && ! count.canceled,
                        "source close discarded blocked uploads or left a runnable Finish");
            }
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
            if (outcome == 3)
            {
                require(lineIsAlive(line) && writes == 1 && ! count.entered && ! count.canceled &&
                            tunnelReceiverPayloadPending(proxy, line, true),
                        "source EOF during negotiation bypassed a held transport");
                tunnelReleaseUpstreamInput(next, line);
                settleClient();
            }
            require(count.entered == 3 && count.delivered == 3 && count.canceled == 0 && writes == 3 &&
                        strstr(sent, "\r\n\r\nonetwo") &&
                        (! outcome ? ls->progress_at > before : (! lineIsAlive(line) && finishes == 1)),
                    "accepted uploads lost order or did not settle on delivery");
        }
        else
        {
            if (outcome == 1)
                sendText(true, "HTTP/1.1 407 Denied\r\n\r\n");
            else
            {
                ls->connect_at = hpcNow(line) - 30000;
                wtimerTestDispatchRepeating(ls->timer.timer);
            }
            require(! lineIsAlive(line) && writes == 1 && count.canceled == 3 && ! count.entered && ! count.delivered &&
                        ! tunnelPayloadPending(line, true),
                    "failed CONNECT leaked or delivered a held upload");
        }
        closeLine();
    }
}

static void acceptAndFinish(void *userdata)
{
    discard     userdata;
    const char *reply = "HTTP/1.1 200 OK\r\n\r\n";
    tunnelPrevDownstreamPayload(next, line, input(reply, stringLength(reply)));
    require(writes == 1 && ((hpc_lstate_t *) lineGetState(line, proxy))->accepted &&
                tunnelReceiverPayloadPending(proxy, line, true),
            "acceptance replayed uploads inside the owner callback");
    tunnelCloseFrom(prev, line);
}

static void finishReadyUploads(bool block_again)
{
    openLine(connect_settings);
    sendText(false, "old");
    sendText(false, "new");
    if (block_again)
    {
        on_write     = 2;
        write_action = 2;
    }
    wloopInvokeNormalCallback(getWorkerLoop(0), acceptAndFinish, NULL);
    settleClient();
    if (block_again)
    {
        require(lineIsAlive(line) && writes == 2 && tunnelReceiverPayloadPending(proxy, line, true),
                "startup replay crossed a renewed hold or lost the queued upload");
        tunnelReleaseUpstreamInput(next, line);
        settleClient();
    }
    const char *body = strstr(sent, "\r\n\r\n");
    require(! lineIsAlive(line) && finishes == 1 && ! previous_finishes && body && ! stringCompare(body + 4, "oldnew"),
            "advisory Pause canceled an earlier admitted upload before ordered Finish");
    closeLine();
}

static void delayedUploadFeedback(bool cancel)
{
    openLine(connect_settings);
    sendText(false, "old");
    sendText(false, "new");
    on_write          = 2;
    write_action      = 13;
    const char *reply = "HTTP/1.1 200 OK\r\n\r\n";
    tunnelPrevDownstreamPayload(next, line, input(reply, stringLength(reply)));
    require(lineRunnableEventCount(line) && writes == 2 && sourcePaused(), "a second upload crossed the receiver gate");
    settleClient();
    require(writes == 2 && established == 130 && sourcePaused() && tunnelReceiverPayloadPending(proxy, line, true) &&
                ! tunnelDispatchHasRunnableEntries(line),
            "a late Pause or hard block failed to hold the producer without polling");
    sendText(false, "arrival");
    require(writes == 2 && ! tunnelDispatchHasRunnableEntries(line), "new input bypassed the blocked suffix");
    if (cancel)
    {
        sourceClose();
        require(lineIsAlive(line) && ! lineRunnableEventCount(line) && writes == 2 && ! finishes &&
                    tunnelPayloadPending(line, true),
                "source close discarded a blocked upload");
        tunnelReleaseUpstreamInput(next, line);
        settleClient();
        require(! lineIsAlive(line) && writes == 4 && finishes == 1 && ! previous_finishes &&
                    strstr(sent, "\r\n\r\noldnewarrival"),
                "source close lost or reordered a blocked upload");
    }
    else
    {
        tunnelReleaseUpstreamInput(next, line);
        require(! sourcePaused() && writes == 4 && strstr(sent, "\r\n\r\noldnewarrival"),
                "last feedback hold did not release the ordered uploads and source");
    }
    closeLine();
}

#ifndef HPC_DNS_TEST
static void closedAdmission(void)
{
    testCaseSet("CONNECT admission refusal and coordinated cancellation");
    request_stop_in_init = true;
    openLine(connect_settings);
    wloop_t      *loop = getWorkerLoop(0);
    hpc_lstate_t *ls   = lineGetState(line, proxy);
    require(wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop) && writes == 1 && tunnelWakePending(&ls->timer),
            "stop request interrupted an admitted Init");
    sendText(false, "older");
    wloopBeginQuiesce(loop);
    /* A late Init cannot start the timer or the next transport. */
    line_t *held = line;
    line         = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, line);
    require(! lineTunnelIsAttached(line, proxy) && next_inits == 1 && ! finishes && ! previous_finishes &&
                twfComponentTimers(loop) == 1,
            "late Init entered the proxy transport");
    tunnelFailLine(prev, line);
    twfReleaseObservedLine(line);
    line = held;
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    sendText(false, "late");
    tunnelDispatchQuiesce(getCurrentWorker());
    require(! twfComponentTimers(loop) && ! tunnelWakePending(&ls->timer) && writes == 1,
            "quiescence left the proxy timer or admitted late traffic");
    /* Existing dispatcher inputs settle during the worker's drain. */
    wloopQuiesceNormalWork(loop);
    tunnelDispatchDrain(getCurrentWorker());
    require(! lineIsAlive(line) && line->aborting && writes == 1 && ! finishes && ! previous_finishes &&
                ! tunnelPayloadPending(line, true),
            "refused release retained a line or input through drain");
    closeLine();
}

#endif

static void connectParserRetirement(void)
{
    const char *reply =
        "HTTP/1.1 103 Early Hints\r\nLink: /hint\r\n\r\n"
        "HTTP/1.1 200 Accepted\r\nContent-Length: invalid\r\nConnection: X-Reply\r\nX-Reply: yes\r\n\r\nold";
    size_t      length = stringLength(reply);
    for (size_t split = 1; split < length; ++split)
    {
        openLine(connect_settings);
        hpc_lstate_t *ls = lineGetState(line, proxy);
        hpc_tstate_t *ts = tunnelGetState(proxy);
        require(! ls->header_scanned && ! ls->trailer_names && ts->max_header == 32768,
                "default CONNECT parsing state changed");
        sendText(false, "upload");
        check_connect_retirement = true;
        on_receive               = 1;
        receive_action           = 9;
        sendn(true, reply, split);
        sendn(true, reply + split, length - split);
        requireParsingRetired();
        const char *expected = split == length - 2 ? "onewld" : split == length - 1 ? "olnewd" : "oldnew";
        require(! stringCompare(received, expected), "CONNECT fragmented body/nested delivery changed FIFO");
        require(strstr(sent, "\r\n\r\nupload") != NULL, "CONNECT lost queued upload");
        closeLine();
        check_connect_retirement = false;
    }
    for (unsigned close = 0; close < 4; ++close)
    {
        openLine(connect_settings);
        sendText(false, "upload");
        check_connect_retirement = true;
        if (close == 0 || close == 3)
        {
            /* Source Finish preserves a ready suffix. A hard queue
             * refusal aborts the stream before the second write. */
            sendText(false, "unsent");
            on_write     = 2;
            write_action = close == 0 ? 4 : 14;
        }
        else if (close == 1)
            close_signal = 3;
        else
        {
            on_receive     = 1;
            receive_action = 5;
        }
        sendText(true, reply);
        require(! lineIsAlive(line), "CONNECT transition callback close did not settle");
        if (close == 0)
            require(writes == 3 && strstr(sent, "uploadunsent") && finishes == 1 && ! previous_finishes,
                    "source Finish lost the ready CONNECT suffix");
        if (close == 3)
            require(writes == 2 && ! strstr(sent, "unsent") && ! finishes && ! previous_finishes && line->aborting,
                    "CONNECT replay continued after inline upload refusal");
        closeLine();
        check_connect_retirement = false;
    }
    openLine(connect_settings);
    require(tunnelGetLineStateSize(proxy) < sizeof(hps_header_t), "client reserves a full HTTP header on every line");
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    check_connect_retirement = true;
    requireParsingRetired();
    hpc_lstate_t *ls = lineGetState(line, proxy);
    ls->progress_at  = hpcNow(line) - 300000;
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(! lineIsAlive(line) && ! line->aborting && previous_finishes == 1 && finishes == 1,
            "accepted CONNECT did not close normally at idle timeout");
    closeLine();
    check_connect_retirement = false;
}

static void responseEnd(bool idle)
{
    testCaseSet(idle ? "proxy response framing at idle timeout" : "proxy response framing at peer EOF");
    static const struct
    {
        const char *response, *prefix;
        bool        truncated;
    } cases[] = {
        {"HTTP/1.1 103 Early Hints\r\nConnection: X-Hint\r\n\r\n", "", false},
        {"HTTP/1.1 103 Early Hints\r\n\r\nH", "", true},
        {"HTTP/1.1 200 OK\r\nConnection: X-End\r\nContent-Length: 6\r\n\r\nabc", "abc", true},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nabc", "abc", true},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Ok: yes\r\n", "abc", true},
        {"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc", "abc", false},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        openLine(get_settings);
        sendText(true, cases[i].response);
        require(lineIsAlive(line) && ! stringCompare(received, cases[i].prefix) &&
                    ! tunnelReceiverPayloadPending(proxy, line, true),
                "unexpected response prefix or pending upload");
        hpc_lstate_t *ls = lineGetState(line, proxy);
        require(! ls->trailer_names, "response retained unnecessary trailer names");
        if (idle)
        {
            ls->progress_at  = hpcNow(line) - 300000;
            wtimerTestDispatchRepeating(ls->timer.timer);
        }
        else
            tunnelCloseFrom(next, line);
        require(! lineIsAlive(line) && line->aborting == cases[i].truncated &&
                    previous_finishes == ! cases[i].truncated && finishes == (idle && ! cases[i].truncated),
                "response framing was ignored at EOF or idle expiry");
        closeLine();
    }
}

static void responseTrailers(void)
{
    testCaseSet("split response trailers after a delivered body");
    static const struct
    {
        const char *trailer;
        bool        has_names, reject;
    } cases[] = {
        {"x-FirST: no\r\n\r\n", true, true},
        {"X-lATE: no\r\n\r\n", true, true},
        {"X-Later: ok\r\nX-Firs: ok\r\n\r\n", true, false},
        {"Content-Type: no\r\n\r\n", false, true},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        openLine(get_settings);
        sendText(true,
                 "HTTP/1.1 103 Early Hints\r\nConnection: X-Later\r\n\r\n"
                 "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
        if (cases[i].has_names)
            sendText(true, "Connection: X-First\r\nConnection: X-Other, X-Late\r\n");
        sendText(true, "\r\n3\r\nabc\r\n0\r\n");
        sendn(true, cases[i].trailer, 3);
        require(lineIsAlive(line) && ! stringCompare(received, "abc"), "partial trailer changed body delivery");
        const hpc_lstate_t *ls = lineGetState(line, proxy);
        require((ls->trailer_names != NULL) == cases[i].has_names, "wrong trailer names retained across reads");
        sendText(true, cases[i].trailer + 3);
        require(! lineIsAlive(line) && line->aborting == cases[i].reject && previous_finishes == ! cases[i].reject &&
                    finishes == ! cases[i].reject && ! stringCompare(received, "abc"),
                "split trailer changed the decoded body or closed the exchange incorrectly");
        closeLine();
    }
}

static void framing(void)
{
    responseEnd(false);
    responseEnd(true);
    responseTrailers();
    testCaseSet("proxy response framing");
    const char *response = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: "
                           "chunked\r\n\r\n3;x=\"y\"\r\nabc\r\n2\r\nde\r\n0\r\nX-Sum: ok\r\n\r\nTAIL";
    size_t      length   = stringLength(response);
    for (size_t split = 1; split < length; ++split)
    {
        openLine(get_settings);
        sendn(true, response, split);
        if (lineIsAlive(line))
            sendn(true, response + split, length - split);
        require(! lineIsAlive(line) && previous_finishes == 1 && ! stringCompare(received, "abcde"),
                "fragmented response/trailer/tail");
        closeLine();
    }
    const char *bad[] = {"HTTP/1.0 200 OK\r\n\r\n",
                         "HTTP/1.1 101 Upgrade\r\n\r\n",
                         "HTTP/1.1 407 Denied\r\n\r\nsecret",
                         "HTTP/1.1 302 Redirect\r\n\r\nsecret",
                         "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
                         "HTTP/1.1 205 Reset\r\nContent-Length: 1\r\n\r\nx",
                         "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Type: x\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        openLine(get_settings);
        sendText(true, bad[i]);
        require(! lineIsAlive(line) && ! received_length, "invalid/error response leaked");
        closeLine();
    }
    openLine(fixed_settings);
    sendText(false, "ab");
    sendText(false, "cdef");
    require(lineIsAlive(line) && strstr(sent, "\r\n\r\nabcdef"), "finite upload closed response direction");
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokTAIL");
    require(! lineIsAlive(line) && previous_finishes == 1 && ! stringCompare(received, "ok"),
            "fixed completion leaked tail");
    closeLine();
    openLine(fixed_settings);
    unsigned before = writes;
    sendText(false, "1234567");
    require(! lineIsAlive(line) && writes == before, "excess fixed bytes escaped");
    closeLine();
    openLine(get_settings);
    sendText(false, "x");
    require(! lineIsAlive(line), "bodyless upload accepted");
    closeLine();
    openLine(chunk_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nearly");
    sendText(false, "upload");
    require(lineIsAlive(line) && strstr(sent, "6\r\nupload\r\n") && ! stringCompare(received, "early"),
            "concurrent streaming response");
    sourceClose();
    require(strstr(sent, "0\r\n\r\n") != NULL, "missing terminal chunk");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 204 No Content\r\n\r\nTAIL");
    require(! lineIsAlive(line) && ! received_length, "no-content response");
    closeLine();
    openLine(get_settings);
    for (unsigned i = 0; i < 33 && lineIsAlive(line); ++i)
        sendText(true, "HTTP/1.1 100 Continue\r\n\r\n");
    require(! lineIsAlive(line), "informational cap");
    closeLine();
}
static void reentry(void)
{
    testCaseSet("complete response with another upload waiting");
    static const char *replies[] = {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                                    "HTTP/1.1 204 No Content\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(replies); ++i)
    {
        openLine(chunk_settings);
        tunnelHoldDownstreamInput(prev, line);
        early_response = replies[i];
        sendText(false, "old");
        early_response      = NULL;
        const bool has_body = i != 2;
        if (has_body)
        {
            require(! received_length && ! previous_finishes && tunnelReceiverPayloadPending(prev, line, false),
                    "the early response did not wait for the reader");
            tunnelReleaseDownstreamInput(prev, line);
            settleClient();
        }
        require(! lineIsAlive(line) && ! line->aborting && previous_finishes == 1 && finishes == 1 &&
                    ! stringCompare(received, has_body ? "ok" : "") && writes == 3 && ! strstr(sent, "late") &&
                    ! lineInputCost(line, true).charge && ! lineInputCost(line, false).charge,
                "a later upload displaced the final response or leaked after completion");
        closeLine();
    }
    testCaseSet("proxy reentry");
    for (unsigned event = 1; event <= 7; ++event)
    {
        openLine(chunk_settings);
        on_write     = 2;
        write_action = event;
        sendText(false, "old");
        if (event == 4 || event == 5 || event == 6)
        {
            /* A receiver closing itself rejects the suffix. Reverse
             * feedback reaches the sender after its admitted chunk. */
            const char *body     = strstr(sent, "\r\n\r\n");
            const char *expected = event == 4 ? "3\r\nold\r\n0\r\n\r\n" : event == 5 ? "3\r\nold" : "3\r\nold\r\n";
            require(! lineIsAlive(line) && body && ! stringCompare(body + 4, expected),
                    "chunk suffix or terminator crossed a finished side");
        }
        else if (event == 2 || event == 7)
        {
            require(strstr(sent, "3\r\nold\r\n") != NULL, "Pause split admitted chunk");
            if (event == 7)
            {
                require(strstr(sent, "old\r\n3\r\nnew\r\n") != NULL,
                        "advisory Pause delayed ready backlog or reordered suffix");
            }
        }
        else
            require(strstr(sent, "old\r\n3\r\nnew\r\n") != NULL, "nested chunk overtook suffix");
        closeLine();
    }
    openLine(chunk_settings);
    on_write     = 2;
    write_action = 11;
    sourceClose();
    require(finishes == 0 && previous_finishes == 0 && established == 0, "terminal callback reflected Finish/Est");
    closeLine();
    openLine(chunk_settings);
    tunnelHoldPressure(next, line, true);
    unsigned before = writes;
    sourceClose();
    require(writes == before + 1 && strstr(sent, "0\r\n\r\n"), "advisory Pause suppressed terminal chunk");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    on_receive     = 1;
    receive_action = 9;
    sendText(true, "old");
    require(! stringCompare(received, "oldnew"), "response reentry FIFO");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    on_receive     = 1;
    receive_action = 10;
    sendText(true, "old");
    require(! stringCompare(received, "oldnew"), "advisory Pause delayed ready response backlog");
    closeLine();
}
static void directBuffers(void)
{
    openLine(connect_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nbanner");
    require(! stringCompare(received, "banner") &&
                last_down_headroom >= bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)),
            "CONNECT delimiter inspection consumed the banner's onward padding");
    sbuf_t   *b        = input("opaque", 6);
    uintptr_t identity = (uintptr_t) b;
    tunnelUpstreamPayload(entry, line, b);
    require(last_up == identity, "CONNECT upload copied");
    b        = input("opaque", 6);
    identity = (uintptr_t) b;
    tunnelDownstreamPayload(proxy, line, b);
    require(last_down == identity, "CONNECT download copied");
    closeLine();
    openLine(fixed_settings);
    b        = input("abcdef", 6);
    identity = (uintptr_t) b;
    tunnelUpstreamPayload(entry, line, b);
    require(last_up == identity, "fixed upload copied");
    closeLine();
    openLine(chunk_settings);
    b            = input("abcdef", 6);
    identity     = (uintptr_t) b;
    on_write     = 2;
    write_action = 2;
    tunnelUpstreamPayload(entry, line, b);
    require(second_up == identity && strstr(sent, "6\r\nabcdef\r\n") && writes == 3, "chunk body/tail bytes");
    closeLine();

    /* A preceding transformation can leave exactly enough space for the
     * actual chunk prefix or one byte too little, including on a pipe. */
    for (size_t room = 3; room <= 4; ++room)
    {
        openLine(chunk_settings);
        b                = input("end", 3);
        identity         = (uintptr_t) b;
        const size_t pad = sbufGetHeadroom(b) - room;
        memorySet(sbufShiftLeft(b, pad), 'x', pad);
        char expected[96];
        require(pad <= sizeof(expected) - 10 &&
                    stringNPrintf(expected, sizeof(expected), "%x\r\n", (unsigned) sbufGetLength(b)) == 4,
                "expected a four-byte chunk prefix");
        memorySet(expected + 4, 'x', pad);
        memoryCopy(expected + 4 + pad, "end\r\n", 6);
        tunnelUpstreamPayload(entry, line, b);
        const char *body = strstr(sent, "\r\n\r\n");
        require(lineIsAlive(line) && writes == 3 && body && ! stringCompare(body + 4, expected) &&
                    ! lineInputCost(line, true).charge,
                "short upload headroom truncated the chunk or leaked a charge");
        if (room == 4)
            require(second_up == identity && ! second_up_headroom, "exact-fit chunk prefix replaced the body");
        else
            require(second_up_headroom >= bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)) - 4U,
                    "chunk replacement lost onward padding");
        closeLine();
    }
    const char *headers[] = {"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n",
                             "HTTP/1.1 200 OK\r\n\r\n",
                             "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(headers); ++i)
    {
        openLine(get_settings);
        sendText(true, headers[i]);
        b        = input("abc", 3);
        identity = (uintptr_t) b;
        tunnelDownstreamPayload(proxy, line, b);
        require(last_down == identity, "body-only download copied");
        b        = input("def", 3);
        identity = (uintptr_t) b;
        tunnelDownstreamPayload(proxy, line, b);
        require(last_down == identity, "exact body boundary copied");
        if (i == 2)
            sendText(true, "\r\n0\r\n\r\nTAIL");
        require(! stringCompare(received, "abcdef"), "direct body bytes");
        closeLine();
    }
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n");
    sendText(true, "ab\r\n3\r\ncde\r\n0\r\n\r\nTAIL");
    require(! lineIsAlive(line) && ! stringCompare(received, "abcde"), "mixed parsing fallback");
    closeLine();
}
static void ordinaryReadPreferences(void)
{
    openLine(connect_settings);
    linePreferOrdinaryReadBoth(line);
    linePreferOrdinaryReadBoth(line);
    sendText(true, "HTTP/1.1 200");
#if WW_HAVE_SPLICE
    // A preference cannot promise ordinary input: an already admitted delivery
    // or a Mux association can still supply a private pipe, including in headers.
    representation = 2;
#endif
    sendText(true, " OK\r\n\r\n");
    for (unsigned i = 0; i < 3; ++i)
    {
        representation     = i;
        sbuf_t   *upload   = input("abc", 3);
        uintptr_t identity = (uintptr_t) upload;
        tunnelUpstreamPayload(proxy, line, upload);
        require(last_up == identity, "read preference changed opaque upload forwarding");
        sbuf_t *download = input("def", 3);
        identity         = (uintptr_t) download;
        tunnelDownstreamPayload(proxy, line, download);
        require(last_down == identity, "read preference changed opaque download forwarding");
    }
    require(linePrefersOrdinaryReadUpstream(line) && linePrefersOrdinaryReadDownstream(line) &&
                ! stringCompare(received, "defdefdef"),
            "mixed representations lost preferences or response bytes");
    representation = 0;
    closeLine();
}

static void additionalBoundaries(void)
{
    init_est     = true;
    close_signal = 1;
    openLine(connect_settings);
    require(! lineIsAlive(line) && finishes == 1 && writes == 1, "Est closure changed the admitted header");
    closeLine();
    init_pause   = true;
    close_signal = 2;
    openLine(connect_settings);
    require(! lineIsAlive(line) && finishes == 1 && writes == 1, "Pause closure changed the admitted header");
    closeLine();
    openLine(connect_settings);
    close_signal = 3;
    sendText(true, "HTTP/1.1 200 OK\r\n\r\ntail");
    require(! lineIsAlive(line) && finishes == 1 && ! stringCompare(received, "tail"),
            "Resume closure overtook the already accepted response");
    closeLine();
    openLine(chunk_settings);
    on_write     = 3;
    write_action = 4;
    sendText(false, "old");
    require(! lineIsAlive(line) && writes == 4 && strstr(sent, "old\r\n0\r\n\r\n"), "tail closure lost terminal order");
    closeLine();
    openLine(get_settings);
    on_receive     = 1;
    receive_action = 4;
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc");
    require(! lineIsAlive(line) && ! stringCompare(received, "abc"), "response callback close");
    closeLine();
    openLine(chunk_settings);
    on_write     = 2;
    write_action = 7;
    sendText(false, "old");
    unsigned pending_writes = writes;
    on_receive              = 1;
    receive_action          = 12;
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    require(! lineIsAlive(line) && writes == pending_writes, "final response resumed canceled upload");
    closeLine();
    /* Maximum interoperable credential pair and lossless path/query bytes. */
    char user[256], password[256], json[2048];
    memorySet(user, 'u', 255);
    user[255] = 0;
    memorySet(password, 'p', 255);
    password[255] = 0;
    stringNPrintf(json,
                  sizeof(json),
                  "{\"target-address\":\"x\",\"port\":443,\"username\":\"%s\",\"password\":\"%s\"}",
                  user,
                  password);
    openLine(json);
    char *auth = strstr(sent, "Proxy-Authorization: Basic ");
    require(auth && (size_t) (strstr(auth, "\r\n") - auth) == stringLength("Proxy-Authorization: Basic ") + 684,
            "maximum Basic encoding");
    closeLine();
    openLine("{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"method\":\"HEAD\",\"body-mode\":\"none\"}");
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nTAIL");
    require(! lineIsAlive(line) && ! received_length, "HEAD delivered body");
    closeLine();
    openLine(connect_settings);
    const size_t large_upload = 2U * 1024 * 1024;
    sbuf_t      *b            = sourceBuffer(large_upload);
    memorySet(sbufGetMutablePtr(b), 0, large_upload);
    sbufSetLength(b, large_upload);
    tunnelUpstreamPayload(entry, line, b);
    hpc_lstate_t *ls;
    require(lineIsAlive(line) && tunnelReceiverPayloadPending(proxy, line, true) && writes == 1,
            "exact upload payload budget admission");
    /* A full upload budget cannot block a response in the other direction. */
    tunnelHoldPressure(next, line, true);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nreply");
    require(! stringCompare(received, "reply") && writes == 1, "full upload blocked response or bypassed Pause");
    tunnelReleaseUpstreamInput(next, line);
    settleClient();
    require(lineIsAlive(line) && writes == 3 && ! tunnelPayloadPending(line, true) && ! sourcePaused(),
            "full upload did not drain on Resume");
    closeLine();
    openLine(connect_settings);
    b = sourceBuffer(large_upload);
    memorySet(sbufGetMutablePtr(b), 0, large_upload);
    sbufSetLength(b, large_upload);
    tunnelUpstreamPayload(entry, line, b);
    sendText(false, "x");
    require(lineIsAlive(line) && writes == 1, "two valid blocked uploads rejected");
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    require(writes == 4 && sent[sent_length - 1] == 'x' && sent_length > large_upload,
            "valid consecutive uploads lost order or bytes");
    closeLine();
    openLine(get_settings);
    char oversized[9000];
    memorySet(oversized, 'x', sizeof(oversized));
    memoryCopy(oversized, "HTTP/1.1 200 ", 13);
    sendn(true, oversized, sizeof(oversized));
    require(! lineIsAlive(line), "status line cap");
    closeLine();
    openLine(
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"body-mode\":\"none\",\"max-header-bytes\":1024}");
    char fields[1024];
    memorySet(fields, 'a', sizeof(fields));
    memoryCopy(fields, "HTTP/1.1 200 OK\r\nX: ", 20);
    sendn(true, fields, sizeof(fields));
    require(! lineIsAlive(line), "incomplete header cap");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    char chunk[1024];
    memorySet(chunk, 'a', sizeof(chunk));
    sendn(true, chunk, sizeof(chunk));
    require(! lineIsAlive(line), "chunk line cap");
    closeLine();
    openLine(fixed_settings);
    sendText(false, "abc");
    unsigned before = writes;
    sourceClose();
    require(writes == before, "truncated fixed upload emitted completion");
    closeLine();
    openLine(connect_settings);
    tunnelCloseFrom(next, line);
    require(! lineIsAlive(line) && ! finishes, "response truncation reflected");
    closeLine();
    /* Real pipe materialization must exceed the deliberately tiny pool tiers. */
#if WW_HAVE_SPLICE
    unsigned old_representation = representation;
    representation              = 1;
    openLine(get_settings);
    char mixed[4096];
    memorySet(mixed, 'b', sizeof(mixed));
    const char *head = "HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n";
    size_t      h    = stringLength(head);
    memoryCopy(mixed, head, h);
    sendn(true, mixed, h + 4000);
    require(! lineIsAlive(line) && received_length == 4000, "large pipe parsing geometry");
    closeLine();
    representation = old_representation;
#endif
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        openLine(mode == 1 ? connect_settings : get_settings);
        wloop_t *loop        = getWorkerLoop(0);
        ls                   = lineGetState(line, proxy);
        const uint64_t start = UINT64_C(5000000000);
        loop->cur_hrtime     = start * 1000;
        ls->progress_at      = start;
        ls->connect_at       = start;
        uint32_t duration    = mode == 0 ? 15000 : mode == 1 ? 30000 : 300000;
        if (mode == 0)
            sendText(true, "HTTP/1.1 200");
        loop->cur_hrtime = (start + duration - 1) * 1000;
        wtimerTestDispatchRepeating(ls->timer.timer);
        require(lineIsAlive(line), "deadline early");
        tunnelHoldPressure(next, line, true);
        tunnelReleaseUpstreamInput(next, line);
        tunnelDownstreamEst(proxy, line);
        loop->cur_hrtime = (start + duration) * 1000;
        wtimerTestDispatchRepeating(ls->timer.timer);
        require(! lineIsAlive(line), "cached deadline missed");
        closeLine();
    }
}

#include "http_proxy_client_queue.h"

static void submitChunkAndFinish(void *userdata)
{
    tunnelNextUpstreamPayload(prev, line, userdata);
    require(writes == 2 && tunnelInputBytes(proxy, line, true) == kTunnelPayloadHandoffBytes + 1U,
            "first piece did not leave the rest of the chunk for a later turn");
    tunnelCloseFrom(prev, line);
}

static void connectIdleTimeout(void)
{
    testCaseSet("CONNECT idle close with a held receiver or a retained suffix");
    for (unsigned up = 0; up < 2; ++up)
        for (size_t suffix = 0; suffix <= 1; ++suffix)
        {
            openLine(connect_settings);
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
            tunnel_t *reader = up ? next : prev;
            tunnelHoldInput(reader, line, up);
            const size_t n = kTunnelPayloadHandoffBytes + suffix;
            sbuf_t      *b = sourceBuffer(n);
            memorySet(sbufGetMutablePtr(b), 'x', n);
            sbufSetLength(b, n);
            if (up)
                tunnelNextUpstreamPayload(prev, line, b);
            else
                tunnelPrevDownstreamPayload(next, line, b);
            settleClient();
            require(tunnelReceiverPayloadPending(reader, line, up) && ! tunnelReceiverPayloadPending(proxy, line, up) &&
                        tunnelInputBytes(proxy, line, up) == suffix,
                    "expected one handoff at the reader and only the suffix at the proxy");

            hpc_lstate_t *ls = lineGetState(line, proxy);
            ls->progress_at  = hpcNow(line) - 300000;
            wtimerTestDispatchRepeating(ls->timer.timer);
            if (suffix)
                require(! lineIsAlive(line) && line->aborting && ! previous_finishes && ! finishes,
                        "idle timeout silently discarded a retained CONNECT suffix");
            else
            {
                require(lineIsAlive(line) && ! line->aborting, "idle timeout canceled the reader's queued write");
                tunnelReleaseInput(reader, line, up);
                settleClient();
                require(! lineIsAlive(line) && ! line->aborting && previous_finishes == 1 && finishes == 1 &&
                            (up ? writes == 2 : received_length == n),
                        "idle close overtook a submitted CONNECT write");
            }
            closeLine();
        }
}

static void emptyResponseProgress(void)
{
    testCaseSet("empty arrivals behind a partial chunk size leave the idle deadline intact");
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1");
    hpc_lstate_t  *ls    = lineGetState(line, proxy);
    wloop_t       *loop  = getWorkerLoop(0);
    const uint64_t start = ls->progress_at;
    loop->cur_hrtime     = (start + 500) * 1000;
    sendText(true, "");
    sendText(true, "");
    require(ls->progress_at == start, "empty response input refreshed idle time");
    sendText(true, "0");
    require(ls->progress_at == start + 500, "new chunk input did not refresh idle time");
    loop->cur_hrtime = (ls->progress_at + 300000) * 1000;
    sendText(true, "");
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(! lineIsAlive(line) && line->aborting, "empty response input prevented idle expiry");
    closeLine();
    wloopUpdateTime(loop);
}

static void limitsAndTimers(void)
{
    testCaseSet("proxy upload limits and deadlines");
    /* A large delivery must cross an open or a parked CONNECT in bounded
     * pieces without an independent whole-delivery allocation ceiling. */
    const size_t large_upload = 2U * 1024 * 1024 + 1;
    for (unsigned accepted = 0; accepted < 2; ++accepted)
    {
        openLine(connect_settings);
        if (accepted)
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
        require(entry == proxy && lineIsAlive(line) && sourcePaused() == ! accepted &&
                    ! tunnelDeliveryPending(line, true),
                "CONNECT did not settle before testing the upload limit");
        buffer_pool_t *pool = lineGetBufferPool(line);
        sbuf_t        *b    = bufferpoolGetBestFit(pool, large_upload, bufferpoolGetLargeBufferPadding(pool));
        memorySet(sbufGetMutablePtr(b), 'X', large_upload);
        sbufSetLength(b, large_upload);
        const tunnel_payload_result_t result = tunnelSubmitPayload(prev, line, true, b, NULL, NULL);
        require(result == (accepted ? kTunnelPayloadInline : kTunnelPayloadQueued),
                "oversized upload reached the wrong admission boundary");
        if (! accepted)
        {
            require(lineIsAlive(line) && writes == 1, "queued upload failed before proxy delivery");
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
        }
        settleClient();
        const char *body = strstr(sent, "\r\n\r\n");
        require(lineIsAlive(line) && body && writes == 4 && strspn(body + 4, "X") == large_upload &&
                    ! tunnelInputHasItem(proxy, line, true) && ! lineInputCost(line, true).charge,
                "oversized upload lost bytes, exceeded the handoff limit or retained a suffix");
        closeLine();
    }
    // Reclaimed body space is physically writable, but a full chunk must
    // use actual padding for its length prefix.
    openLine(chunk_settings);
    sbuf_t *full = sourceBuffer(kTunnelPayloadHandoffBytes + 8);
    sbufSetLength(full, kTunnelPayloadHandoffBytes + 8);
    sbufShiftRight(full, 8);
    memorySet(sbufGetMutablePtr(full), 'R', kTunnelPayloadHandoffBytes);
    tunnelNextUpstreamPayload(prev, line, full);
    settleClient();
    static const char full_header[] = "\r\n\r\n100000\r\n";
    const char       *recovered     = strstr(sent, full_header);
    require(recovered && writes == 3 &&
                strspn(recovered + sizeof(full_header) - 1, "R") == kTunnelPayloadHandoffBytes &&
                ! stringCompare(recovered + sizeof(full_header) - 1 + kTunnelPayloadHandoffBytes, "\r\n"),
            "chunk framing changed the full body after a prefix read");
    closeLine();

    /* Finish can reach the proxy before the next writer turn. Only the
     * first piece carries a size, and the final CRLF precedes the zero chunk. */
    openLine(chunk_settings);
    sbuf_t *chunk = sourceBuffer(large_upload);
    sbufSetLength(chunk, large_upload);
    memorySet(sbufGetMutablePtr(chunk), 'X', large_upload);
    wloopInvokeNormalCallback(getWorkerLoop(0), submitChunkAndFinish, chunk);
    settleClient();
    static const char start[] = "\r\n\r\n200001\r\n";
    const char       *body    = strstr(sent, start);
    require(body != NULL, "missing size of the complete chunk");
    body += sizeof(start) - 1;
    require(! lineIsAlive(line) && ! line->aborting && finishes == 1 && writes == 6 &&
                strspn(body, "X") == large_upload && ! stringCompare(body + large_upload, "\r\n0\r\n\r\n") &&
                ! lineInputCost(line, true).charge,
            "Finish repeated a prefix, lost chunk bytes or left a retained upload");
    closeLine();

    openLine(get_settings);
    sendText(true, "HTTP/1.1 103 Early Hints\r\n\r\n");
    hpc_lstate_t  *ls         = lineGetState(line, proxy);
    wloop_t       *loop       = getWorkerLoop(0);
    const uint64_t first_byte = hpcNow(line) + 15001;
    loop->cur_hrtime          = (first_byte - 1) * 1000;
    sendText(true, "");
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(lineIsAlive(line), "completed 103 left a header deadline active");
    loop->cur_hrtime = first_byte * 1000;
    sendText(true, "H");
    loop->cur_hrtime = (first_byte + 14999) * 1000;
    sendText(true, "T");
    sendText(true, "");
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(lineIsAlive(line), "header timer started before the first final response byte");
    loop->cur_hrtime = (first_byte + 15000) * 1000;
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(! lineIsAlive(line) && line->aborting, "later arrivals extended the partial header deadline");
    closeLine();
    wloopUpdateTime(loop);
    openLine(connect_settings);
    ls             = lineGetState(line, proxy);
    ls->connect_at = hpcNow(line) - 30000;
    tunnelHoldPressure(next, line, true);
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(! lineIsAlive(line), "paused CONNECT deadline");
    closeLine();
    openLine(get_settings);
    ls              = lineGetState(line, proxy);
    ls->progress_at = hpcNow(line) - 300000;
    wtimerTestDispatchRepeating(ls->timer.timer);
    require(! lineIsAlive(line), "idle deadline");
    closeLine();
}
#ifdef HPC_DNS_TEST
#include "http_proxy_client_dns_cases.h"
#endif
int main(void)
{
    testSpliceInventoryInitialize(64);
    testCaseSet("http_proxy_client_lifecycle_test");
    discard representation;
    GSTATE.flag_initialized = true;
    GSTATE.line_close_timeout_ms = 600000;
    GSTATE.workers_count    = 1;
    master_pool_t *large = masterpoolCreateWithCapacity(8), *medium = masterpoolCreateWithCapacity(8),
                  *small = masterpoolCreateWithCapacity(8), *splice = masterpoolCreateWithCapacity(8),
                  *ios  = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool = bufferpoolCreate(large, medium, small, 4, 1024, 512, 128, 4096, 4096);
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
    wloopUpdateTime(loop);
    configuration();
#ifdef HPC_TIMER_TEST
    requestTimerRefusal();
#endif
#ifdef HPC_DNS_TEST
    dnsTests();
#endif
    startup();
    pinnedDestinations();
    combinedPressure();
    blockedUpload();
    finishReadyUploads(false);
    finishReadyUploads(true);
    delayedUploadFeedback(false);
    delayedUploadFeedback(true);
    connectParserRetirement();
    framing();
    reentry();
    directBuffers();
    ordinaryReadPreferences();
    connectReadPressure();
    fullQueue();
    connectIdleTimeout();
    emptyResponseProgress();
    limitsAndTimers();
    additionalBoundaries();
#if WW_HAVE_SPLICE
    for (representation = 1; representation <= 2; ++representation)
    {
        startup();
        combinedPressure();
        connectParserRetirement();
        framing();
        reentry();
        directBuffers();
    }
#endif
#ifdef HPC_DNS_TEST
    dnsShutdown();
#else
    closedAdmission();
#endif
    wloopDestroy(&loop);
    testWorkerUnbindWID();
    threadsafegenericpoolDestroy(io_pool);
    bufferpoolDestroy(pool);
    master_pool_t *pools[] = {large, medium, small, splice, ios};
    for (size_t i = 0; i < ARRAY_SIZE(pools); ++i)
    {
        masterpoolMakeEmpty(pools[i]);
        masterpoolDestroy(pools[i]);
    }
    puts("http_proxy_client_lifecycle: passed");
    return 0;
}
