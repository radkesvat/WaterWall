/*
 * Covers: router splice, startup reentry, SniffRouter deadlines and no-route Init.
 * Cases: testOrderedOffers, testIneligibleProtocolCannotDelayUdp, testDeferredOfferReplay, testDatagramSelection,
 * testRouting, testMetadataRouting, testStartupReplay, testPendingPause, testPendingPauseBoundary,
 * testBorrowedFinish, testLargeStartup, testExplicitNextTarget, testSelectedReaderDeparture, testClose,
 * testLargeCompleteHeader, testCapabilities
 * CTest: waterwall.router_splice_unit
 */
#include "Router/interface.h"
#include "fixtures/splice_inventory.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "Router/structure.h"
#include "SniffRouter/interface.h"
#include "SniffRouter/structure.h"
#include "fixtures/single_worker.h"
#include "tunnel_dispatch.h"
#include "wloop_internal.h"

#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

enum
{
    kOnwardPadding = 192
};

static _Atomic(sbuf_t *) disposal_buffer;
static atomic_uint      *disposal_counter;
static bool              check_datagram_sniff_disposal;
static unsigned          sniff_view_destroys;

void __real_sbufDestroy(sbuf_t *buf);
void __real_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf);
void __wrap_sbufDestroy(sbuf_t *buf);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf);

static void watchBufferDisposal(sbuf_t *buf, atomic_uint *counter)
{
    assert(atomic_load_explicit(&disposal_buffer, memory_order_acquire) == NULL);
    disposal_counter = counter;
    atomic_store_explicit(&disposal_buffer, buf, memory_order_release);
}

static void observeBufferDisposal(sbuf_t *buf)
{
    sbuf_t *expected = buf;
    if (atomic_compare_exchange_strong_explicit(
            &disposal_buffer, &expected, NULL, memory_order_acq_rel, memory_order_acquire))
        atomicAddExplicit(disposal_counter, 1, memory_order_release);
}

void __wrap_sbufDestroy(sbuf_t *buf)
{
    if (check_datagram_sniff_disposal && sbufGetInitialHeadroom(buf) == 0)
        ++sniff_view_destroys;
    observeBufferDisposal(buf);
    __real_sbufDestroy(buf);
}

void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf)
{
    // Every fixture datagram has onward padding; the detached inspection copy has none.
    require(! check_datagram_sniff_disposal || sbufGetInitialHeadroom(buf) != 0,
            "detached UDP sniff view was returned to the buffer pool");
    observeBufferDisposal(buf);
    __real_bufferpoolReuseBuffer(pool, buf);
}

typedef struct router_fixture_s
{
    node_t          node;
    tunnel_t       *router;
    tunnel_t       *prev;
    tunnel_t       *owner;
    tunnel_t       *next;
    tunnel_t       *target;
    tunnel_chain_t *chain;
    line_t         *line;
    tunnel_t       *expected_receiver;
    sbuf_t         *expected_buffer;
    const uint8_t  *expected_bytes;
    uint32_t        expected_length;
    uint8_t         expected_transport;
    uint8_t         rewrite_transport;
    bool            check_selection;
    unsigned        inits;
    uint32_t        timers_at_init;
    unsigned        payloads;
    unsigned        finishes;
    bool            expect_splice;
    bool            hold_on_init;
    bool            close_on_init;
    bool            close_on_payload;
    bool            close_after_extra_input;
    unsigned        owner_finishes;
    bool            reenter_init;
    bool            reenter_empty;
    bool            reenter_payload;
    bool            reenter_splice;
    bool            extra_input_in_init;
    sbuf_t         *queued_input;
    bool            init_running;
    bool            record_startup;
    bool            record_callbacks;
    const char     *init_signals;
    char            callback_trace[64];
    unsigned        callback_count;
    char            startup_bytes[256];
    uint32_t        startup_length;
    unsigned        downstream_ests;
    const uint8_t  *datagram_bytes[8];
    uint32_t        datagram_lengths[8];
    unsigned        datagram_count;
} router_fixture_t;

static router_fixture_t *fixture;

static sbuf_t *payload(const void *data, uint32_t length, bool splice, uint32_t prefix);

static void recordCallback(char event)
{
    if (! fixture->record_callbacks)
        return;
    require(fixture->callback_count + 1 < sizeof(fixture->callback_trace), "callback trace overflow");
    fixture->callback_trace[fixture->callback_count++] = event;
    fixture->callback_trace[fixture->callback_count]   = '\0';
}

static void sendUpstreamSignals(tunnel_t *t, line_t *l, const char *signals)
{
    for (; signals != NULL && *signals != '\0'; ++signals)
    {
        if (*signals == 'U')
            tunnelHoldPressure(t, l, false);
        else
        {
            require(*signals == 'R', "invalid fixture pressure signal");
            tunnelReleaseDownstreamInput(t, l);
        }
    }
}

static void established(tunnel_t *t, line_t *l)
{
    discard l;
    require(t == fixture->prev, "Est did not reach the previous side");
    ++fixture->downstream_ests;
}

static void requireTransparentRoute(router_fixture_t *f)
{
    require(lineTunnelIsAttached(f->line, f->router), "router lost its position");
    require(tunnelIsTransparentForLine(f->router, f->line), "router stayed active after selecting its branch");
    const uint8_t *state = lineGetState(f->line, f->router);
    for (uint32_t i = 0; i < f->router->lstate_size; ++i)
        require(state[i] == 0, "transparent router retained line state");
}

static void repeatSignals(router_fixture_t *f)
{
    const unsigned down_ests    = f->downstream_ests;
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelHoldPressure(f->prev, f->line, false);
        tunnelHoldPressure(f->expected_receiver, f->line, true);
        require(tunnelConsumerPaused(f->prev, f->line, true) &&
                    tunnelConsumerPaused(f->expected_receiver, f->line, false),
                "selected path lost a hold");
        tunnelPrevDownstreamEst(f->expected_receiver, f->line);
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelReleaseDownstreamInput(f->prev, f->line);
        tunnelReleaseUpstreamInput(f->expected_receiver, f->line);
        require(! tunnelConsumerPaused(f->prev, f->line, true) &&
                    ! tunnelConsumerPaused(f->expected_receiver, f->line, false),
                "selected path retained a hold");
    }
    require(f->downstream_ests == down_ests + 2, "repeat Est did not reach the previous side");
}

static void finish(tunnel_t *t, line_t *l)
{
    require(l == fixture->line, "Finish used a different line");
    recordCallback('F');
    ++fixture->finishes;
    if (t == fixture->prev && fixture->owner != NULL)
    {
        require(lineIsAlive(l) && ! lineTunnelIsAttached(l, fixture->expected_receiver),
                "borrower outlived its line or saw a live sender");
    }
}

static void finishOwner(tunnel_t *t, line_t *l)
{
    require(t == fixture->owner && l == fixture->line, "delayed Finish used the wrong owner or line");
    ++fixture->owner_finishes;
}

/* Place the Finish past the turn boundary using real reverse notifications.
 * Est stays ordered when the branch seals the edge. Pending pressure is withdrawn. */
static void closeBranch(tunnel_t *t, line_t *l)
{
    if (fixture->owner != NULL)
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(t, l);
    tunnelCloseFrom(t, l);
}

static void completeDelayedFinish(router_fixture_t *f, unsigned earlier_inputs)
{
    // The branch closed before input submitted during Init or the
    // first write could return to the selector. Each still takes a dispatch turn.
    require(lineIsAlive(f->line) && lineTunnelIsAttached(f->line, f->router) &&
                ! lineTunnelIsAttached(f->line, f->expected_receiver) && f->finishes == 0 &&
                f->downstream_ests == kTunnelDispatchQuantum - earlier_inputs &&
                lineRunnableEventCount(f->line) == 1 + earlier_inputs,
            "a queued Finish retired the wrong participants before its turn");
    wloop_t *loop = getWorkerLoop(0);
    atomicStoreRelaxed(&loop->status, WLOOP_STATUS_RUNNING);
    require(wloopProcessEvents(loop, 0) >= 0, "could not run the pending Finish");
    atomicStoreRelaxed(&loop->status, WLOOP_STATUS_STOP);
    require(f->downstream_ests == kTunnelDispatchQuantum && ! lineIsAlive(f->line) && f->owner_finishes == 1,
            "delayed Finish lost Est or missed the owner");
}

static void init(tunnel_t *t, line_t *l)
{
    require(t == fixture->expected_receiver, "initialized the wrong route");
    fixture->timers_at_init = getWorkerLoop(lineGetWID(l))->ntimers;
    address_context_t *dest = lineGetDestinationAddressContext(l);
    if (fixture->expected_transport != 0)
        require(addresscontextGetTransportOffer(dest) == fixture->expected_transport,
                "branch Init did not receive the selected transport");
    if (fixture->rewrite_transport != 0)
        addresscontextSetTransportOffer(dest, fixture->rewrite_transport);
    recordCallback('I');
    ++fixture->inits;
    fixture->init_running = true;
    require(tunnelConsumerPaused(t, l, false) == tunnelConsumerPaused(fixture->router, l, false),
            "new branch did not inherit the current level before Init");
    sendUpstreamSignals(fixture->prev, l, fixture->init_signals);
    if (fixture->hold_on_init)
        tunnelHoldUpstreamInput(t, l);
    if (fixture->queued_input != NULL)
        tunnelUpstreamPayload(fixture->router, l, fixture->queued_input);
    else if (fixture->reenter_init)
    {
        tunnelUpstreamPayload(fixture->router, l, payload("I", 1, fixture->reenter_splice, 0));
        if (fixture->reenter_empty)
            tunnelUpstreamPayload(fixture->router, l, payload("", 0, false, 0));
    }
    if (fixture->extra_input_in_init && ! fixture->close_on_init)
    {
        require(tunnelConsumerPaused(t, l, false), "nested input lost the inherited hold");
        tunnelUpstreamPayload(fixture->router, l, payload("Q", 1, false, 0));
    }
    if (fixture->check_selection)
    {
        // Even input already waiting at the busy router must use the branch's decision.
        require(addresscontextDestinationIsPinned(dest) && dest->port == 345 && dest->domain == NULL,
                "branch did not receive the pinned endpoint");
        addresscontextSetDestinationPinned(dest, false);
        require(addresscontextSetObservedDomain(dest, (const uint8_t *) "selected.test", 13),
                "could not record the branch's observed name");
    }
    fixture->init_running = false;
    recordCallback('i');
    if (fixture->close_on_init || fixture->close_after_extra_input)
        closeBranch(t, l);
}

static input_result_t receive(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    require(t == fixture->expected_receiver, "payload reached the wrong route/direction");
    require(! fixture->init_running, "startup payload escaped before the selected Init returned");
    recordCallback('P');
    if (fixture->datagram_count != 0)
    {
        require(fixture->payloads < fixture->datagram_count, "unexpected UDP replay delivery");
        const unsigned index  = fixture->payloads;
        const uint32_t length = fixture->datagram_lengths[index];
        if (fixture->check_selection)
        {
            const routing_context_t *route = lineGetRoutingContext(l);
            require(route->src_ctx.port == 123 && route->dest_ctx.port == 345 && route->local_listener_port == 567 &&
                        route->peer_source_port == 789 && route->dest_ctx.domain_resolved &&
                        ! addresscontextDestinationIsPinned(&route->dest_ctx) && route->dest_ctx.domain != NULL &&
                        strcmp(route->dest_ctx.domain, "selected.test") == 0 && route->src_ctx.domain != NULL &&
                        strcmp(route->src_ctx.domain, "source.test") == 0,
                    "datagram replay lost ingress metadata or restored the pre-selection endpoint");
        }
        if (fixture->rewrite_transport != 0)
            require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == fixture->rewrite_transport,
                    "replay undid the transport chosen by branch Init");
        require(sbufGetLength(buf) == length, "UDP replay changed datagram boundaries");
        require(sbufIsSplice(buf) == (fixture->reenter_splice && (index == 2 || index == 4)),
                "UDP replay changed the queued datagram representation");
        require(sbufGetHeadroom(buf) >= kOnwardPadding, "UDP replay lost onward padding");
        if (sbufIsSplice(buf))
        {
            uint8_t byte;
            require(length == 1, "unexpected splice datagram length");
            sbufReadRangeToMemory(buf, &byte, 1);
            require(byte == fixture->datagram_bytes[index][0], "queued splice datagram arrived out of order");
        }
        else
            require(length == 0 || memcmp(sbufGetRawPtr(buf), fixture->datagram_bytes[index], length) == 0,
                    "UDP replay changed datagram contents or order");
        lineReuseBuffer(l, buf);
        ++fixture->payloads;
        if (fixture->reenter_payload)
        {
            fixture->reenter_payload = false;
            tunnelUpstreamPayload(fixture->router, l, payload("P", 1, fixture->reenter_splice, 0));
        }
        if (fixture->check_selection && fixture->payloads == 1)
            tunnelHoldUpstreamInput(t, l);
        if (fixture->close_on_payload)
            closeBranch(t, l);
        return kInputReady;
    }
    if (fixture->record_startup)
    {
        if (fixture->queued_input != NULL && fixture->payloads == 1)
        {
            require(buf == fixture->queued_input, "startup input buffer replaced before delivery");
            fixture->queued_input = NULL;
        }
        const uint32_t length = sbufGetLength(buf);
        require(length <= sizeof(fixture->startup_bytes) - fixture->startup_length, "startup trace overflow");
        sbufReadRangeToMemory(buf, fixture->startup_bytes + fixture->startup_length, length);
        fixture->startup_length += length;
        lineReuseBuffer(l, buf);
        ++fixture->payloads;
        if (fixture->reenter_payload)
        {
            fixture->reenter_payload = false;
            tunnelHoldPressure(t, l, true);
            tunnelHoldPressure(t, l, true);
            tunnelUpstreamPayload(fixture->router, l, payload("P", 1, false, 0));
        }
        if (fixture->close_on_payload)
            closeBranch(t, l);
        return kInputReady;
    }
    require(sbufIsSplice(buf) == fixture->expect_splice, "incorrect payload representation");
    require(! fixture->expected_buffer || buf == fixture->expected_buffer, "opaque forwarding replaced the buffer");
    require(sbufGetHeadroom(buf) >= kOnwardPadding, "materialization lost onward padding");
    require(sbufGetLength(buf) == fixture->expected_length, "replay changed payload length");
    uint8_t *bytes = memoryAllocate(fixture->expected_length);
    require(bytes != NULL, "allocate received-byte comparison");
    sbufReadRangeToMemory(buf, bytes, fixture->expected_length);
    require(memcmp(bytes, fixture->expected_bytes, fixture->expected_length) == 0, "replay changed payload bytes");
    memoryFree(bytes);
    lineReuseBuffer(l, buf);
    ++fixture->payloads;
    if (fixture->close_on_payload)
        closeBranch(t, l);
    return kInputReady;
}

static void setupRoute(router_fixture_t *f, bool sniffrouter, bool target, bool sniffing, bool resolve_domains,
                       bool borrowed)
{
    check_datagram_sniff_disposal = false;
    sniff_view_destroys           = 0;

    memoryZero(f, sizeof(*f));
    fixture                    = f;
    f->node                    = sniffrouter ? nodeSniffRouterGet() : nodeRouterGet();
    f->node.name               = (char *) "router-test";
    f->node.next               = (char *) "default";
    f->node.node_settings_json = resolve_domains ? cJSON_Parse("{\"dns-behaviour\":{\"resolve\":true}}") : NULL;
    f->router                  = f->node.createHandle(&f->node);
    require(f->router != NULL, "construct router");
    f->prev   = tunnelCreate(NULL, 0, 0);
    f->next   = tunnelCreate(NULL, 0, 0);
    f->target = tunnelCreate(NULL, 0, 0);
    require(f->prev && f->next && f->target, "construct fixture endpoints");
    f->prev->fnPayloadD = f->next->fnPayloadU = f->target->fnPayloadU = receive;
    f->prev->fnFinishD = f->next->fnFinishU = f->target->fnFinishU = finish;
    f->next->fnInitU = f->target->fnInitU                          = init;
    f->prev->fnEstD                                                = established;
    if (borrowed)
    {
        f->owner = tunnelCreate(NULL, 0, 0);
        require(f->owner != NULL, "construct owner behind previous borrower");
        f->owner->fnFinishD = finishOwner;
        tunnelBind(f->owner, f->prev);
    }
    tunnelBind(f->prev, f->router);
    tunnelBind(f->router, f->next);
    tunnelBindDown(f->router, f->target);
    f->expected_receiver = target ? f->target : f->next;

    if (sniffrouter && (sniffing || target))
    {
        sniffrouter_tstate_t *ts = tunnelGetState(f->router);
        ts->routes               = memoryAllocateZero(sizeof(*ts->routes));
        ts->routes_count         = 1;
        ts->routes[0].tunnel     = f->target;
        cJSON *route             = cJSON_Parse(target ? "{\"domain\":\"route.test\"}" : "{\"domain\":\"other.test\"}");
        require(sniffrouterLoadRouteMatch(ts, route, 0), "parse SniffRouter fixture route");
        cJSON_Delete(route);
    }
    else if (! sniffrouter)
    {
        router_tstate_t *ts = tunnelGetState(f->router);
        ts->sniffing_modes  = sniffing ? kRouterSniffHttp1 | kRouterSniffTls : 0;
        if (target)
        {
            ts->rules                  = memoryAllocateZero(sizeof(*ts->rules));
            ts->rules_count            = 1;
            ts->rules[0].target_tunnel = f->target;
        }
    }

    tunnel_t *nodes[] = {f->prev, f->router, f->next, f->target, f->owner};
    f->chain          = twfChainCreate(nodes, borrowed ? 5 : 4, false);
    f->line           = twfObservedLine(borrowed ? f->owner : f->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f->line), kAddressContextTransportTcp);
}

static void setupBeforeInit(router_fixture_t *f, bool sniffrouter, bool target, bool sniffing, bool resolve_domains)
{
    setupRoute(f, sniffrouter, target, sniffing, resolve_domains, false);
}

static void setup(router_fixture_t *f, bool sniffrouter, bool target, bool sniffing, bool resolve_domains)
{
    setupBeforeInit(f, sniffrouter, target, sniffing, resolve_domains);
    tunnelUpstreamInit(f->router, f->line);
}

static void teardown(router_fixture_t *f)
{
    if (lineIsAlive(f->line))
        tunnelCloseFrom(f->owner != NULL ? f->owner : f->prev, f->line);
    twfReleaseObservedLine(f->line);
    twfChainDestroy(f->chain);
    if (f->owner != NULL)
        tunnelDestroy(f->owner);
    f->router->onDestroy(f->router, wwLifecycleStartupRollback());
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    tunnelDestroy(f->target);
    memoryFree(f->node.type);
    cJSON_Delete(f->node.node_settings_json);
    check_datagram_sniff_disposal = false;
    fixture                       = NULL;
}

static sbuf_t *payload(const void *data, uint32_t length, bool splice, uint32_t prefix)
{
    buffer_pool_t *pool = getWorkerBufferPool(0);
    if (! splice)
    {
        sbuf_t *buf = bufferpoolGetBestFit(pool, length, kOnwardPadding);
        sbufWrite(buf, data, length);
        sbufSetLength(buf, length);
        return buf;
    }
#if WW_HAVE_SPLICE
    require(prefix <= length && prefix <= kOnwardPadding, "invalid test prefix");
    sbuf_t *buf = bufferpoolGetSpliceBuffer(pool);
    require(buf != NULL, "allocate real splice buffer");
    const uint8_t *bytes = data;
    const uint32_t body  = length - prefix;
    require(write(sbufSpliceMetadata(buf).pipefd[1], bytes + prefix, body) == (ssize_t) body, "populate private pipe");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    sbufShiftLeft(buf, prefix);
    sbufWrite(buf, bytes, prefix);
    return buf;
#else
    discard data;
    discard length;
    discard prefix;
    require(false, "splice fixture on unsupported build");
    return NULL;
#endif
}

static void expect(router_fixture_t *f, const void *bytes, uint32_t length, bool splice, sbuf_t *identity)
{
    f->expected_bytes  = bytes;
    f->expected_length = length;
    f->expect_splice   = splice;
    f->expected_buffer = identity;
}

static uint32_t makeClientHello(uint8_t *buf, uint16_t padding)
{
    static const char sni[] = "route.test";
    uint8_t          *p     = buf;
    *p++                    = 0x16;
    *p++                    = 0x03;
    *p++                    = 0x01;
    uint8_t *record_length  = p;
    p += 2;
    *p++                  = 0x01;
    uint8_t *hello_length = p;
    p += 3;
    uint8_t *body = p;
    *p++          = 0x03;
    *p++          = 0x03;
    memorySet(p, 0x11, 32);
    p += 32;
    *p++ = 0;
    PUT_BE16(p, 2);
    p += 2;
    PUT_BE16(p, 0x1301);
    p += 2;
    *p++                       = 1;
    *p++                       = 0;
    uint8_t *extensions_length = p;
    p += 2;
    if (padding)
    {
        PUT_BE16(p, 21);
        PUT_BE16(p + 2, padding);
        p += 4;
        memoryZero(p, padding);
        p += padding;
    }
    PUT_BE16(p, 0);
    PUT_BE16(p + 2, 5 + sizeof(sni) - 1);
    PUT_BE16(p + 4, 3 + sizeof(sni) - 1);
    p += 6;
    *p++ = 0;
    PUT_BE16(p, sizeof(sni) - 1);
    p += 2;
    memoryCopy(p, sni, sizeof(sni) - 1);
    p += sizeof(sni) - 1;
    PUT_BE16(extensions_length, p - extensions_length - 2);
    PUT_BE24(hello_length, p - body);
    PUT_BE16(record_length, p - buf - 5);
    return (uint32_t) (p - buf);
}

static void testRouting(bool sniffrouter, bool target, bool splice, bool tls)
{
    router_fixture_t f;
    setup(&f, sniffrouter, target, true, false);
    static const char http[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\ncoalesced-body";
    uint8_t           request[128];
    uint32_t          length = tls ? makeClientHello(request, 0) : sizeof(http) - 1;
    if (! tls)
        memoryCopy(request, http, length);
    const uint32_t split = tls ? 7 : 12;
    tunnelUpstreamPayload(f.router, f.line, payload(request, split, splice, splice ? 3 : 0));
    require(f.inits == 0 && f.payloads == 0, "incomplete request committed a route");
    require(tunnelInputBytes(f.router, f.line, true) == split && lineInputCost(f.line, true).bytes == split &&
                ! lineQueuedPayloadCount(f.line, true),
            "undecided input did not remain visible and charged to WW");
    tunnelUpstreamPayload(f.router, f.line, payload("", 0, false, 0));
    require(tunnelInputBytes(f.router, f.line, true) == split, "empty delivery consumed the partial prefix");
    expect(&f, request, length, false, NULL);
    tunnelUpstreamPayload(f.router, f.line, payload(request + split, length - split, ! splice && WW_HAVE_SPLICE, 0));
    require(f.inits == 1 && f.payloads == 1, "request was not replayed exactly once");
    requireTransparentRoute(&f);
    repeatSignals(&f);

    static const char opaque[] = "later opaque payload";
    sbuf_t           *buf      = payload(opaque, sizeof(opaque) - 1, splice, splice ? 4 : 0);
    expect(&f, opaque, sizeof(opaque) - 1, splice, buf);
    tunnelUpstreamPayload(f.router, f.line, buf);
    f.expected_receiver = f.prev;
    buf                 = payload(opaque, sizeof(opaque) - 1, splice, splice ? 4 : 0);
    expect(&f, opaque, sizeof(opaque) - 1, splice, buf);
    tunnelDownstreamPayload(f.router, f.line, buf);
    require(f.payloads == 3, "opaque traffic failed in one direction");
    teardown(&f);
}

static void testMetadataRouting(bool sniffrouter, bool target, bool splice)
{
    router_fixture_t f;
    setup(&f, sniffrouter, target, false, false);
    require(f.inits == 1, "metadata route did not commit during Init");
    requireTransparentRoute(&f);
    repeatSignals(&f);
    static const char data[] = "metadata-route-body";
    sbuf_t           *buf    = payload(data, sizeof(data) - 1, splice, 0);
    expect(&f, data, sizeof(data) - 1, splice, buf);
    tunnelUpstreamPayload(f.router, f.line, buf);
    require(f.payloads == 1, "metadata route dropped payload");
    teardown(&f);
}

static void setTransportRules(router_fixture_t *f, const char *json_text, bool same_target)
{
    router_tstate_t *ts = tunnelGetState(f->router);
    routerRuleTableDestroy(ts);
    cJSON *rules = cJSON_Parse(json_text);
    require(cJSON_IsArray(rules), "invalid transport rules fixture");
    ts->rules_count = (uint32_t) cJSON_GetArraySize(rules);
    ts->rules       = memoryAllocateZero(ts->rules_count * sizeof(*ts->rules));
    for (uint32_t i = 0; i < ts->rules_count; ++i)
    {
        router_rule_t *rule  = &ts->rules[i];
        uint32_t       count = 0;
        require(routerRuleParseConditions(rule, cJSON_GetArrayItem(rules, (int) i), i, &count),
                "failed to parse transport rule");
        rule->target_tunnel = i == 0 || same_target ? f->target : f->next;
        ts->needed_protocols |= rule->protocol.wanted_flags;
        ts->needs_http_upgrade_attribute |= rule->attributes.present;
    }
    cJSON_Delete(rules);
}

static void testOrderedOffers(void)
{
    static const struct
    {
        const char *name;
        const char *rules;
        uint8_t     offer;
        uint8_t     expected_transport;
        bool        target;
        bool        same_target;
        bool        pin;
    } cases[] = {
        {"UDP rule first",
         "[{\"network\":\"udp\"},{\"network\":\"tcp\"}]",
         kAddressContextTransportBoth,
         kAddressContextTransportUdp,
         true,
         false,
         false},
        {"TCP rule first",
         "[{\"network\":\"tcp\"},{\"network\":\"udp\"}]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         true,
         false,
         false},
        {"UDP rule first with a shared target",
         "[{\"network\":\"udp\"},{\"network\":\"tcp\"}]",
         kAddressContextTransportBoth,
         kAddressContextTransportUdp,
         true,
         true,
         false},
        {"TCP rule first with a shared target",
         "[{\"network\":\"tcp\"},{\"network\":\"udp\"}]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         true,
         true,
         false},
        {"UDP rule fails its port predicate",
         "[{\"network\":\"udp\",\"destination-port\":53},{\"network\":\"tcp\"}]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         true,
         true,
         false},
        {"A failed UDP rule cannot narrow a later port-only rule",
         "[{\"network\":\"udp\",\"destination-port\":53},{\"destination-port\":80}]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         false,
         false,
         false},
        {"An incompatible UDP rule cannot defer a TCP input",
         "[{\"network\":\"udp\",\"protocol\":\"tls\"},{\"network\":\"tcp\"}]",
         kAddressContextTransportTcp,
         kAddressContextTransportTcp,
         false,
         false,
         false},
        {"Combined rule",
         "[{\"network\":\"tcp,udp\"}]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         true,
         false,
         false},
        {"Rule without a network",
         "[{\"destination-port\":80}]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         true,
         false,
         false},
        {"Default route with both",
         "[]",
         kAddressContextTransportBoth,
         kAddressContextTransportTcp,
         false,
         false,
         false},
        {"Default route with UDP", "[]", kAddressContextTransportUdp, kAddressContextTransportUdp, false, false, false},
        {"Pinned UDP stays exact",
         "[{\"network\":\"tcp\"},{\"network\":\"udp\"}]",
         kAddressContextTransportUdp,
         kAddressContextTransportUdp,
         false,
         false,
         true},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        testCaseSet(cases[i].name);
        router_fixture_t f;
        setupBeforeInit(&f, false, cases[i].target, false, false);
        setTransportRules(&f, cases[i].rules, cases[i].same_target);
        f.expected_transport    = cases[i].expected_transport;
        address_context_t *dest = lineGetDestinationAddressContext(f.line);
        address_context_t *src  = lineGetSourceAddressContext(f.line);
        require(addresscontextSetIpAddressPortProtocol(dest, "203.0.113.2", 80, IP_PROTO_TCP),
                "could not set fixture destination");
        addresscontextSetTransportOffer(dest, cases[i].offer);
        addresscontextSetOnlyProtocol(src, IP_PROTO_TCP);
        addresscontextSetDestinationPinned(dest, cases[i].pin);
        addresscontextSetResolverDns(dest, cases[i].pin);
        tunnelUpstreamInit(f.router, f.line);
        require(f.inits == 1, "transport rule did not commit during Init");
        require(addresscontextClassifyTransport(src) == kAddressContextTransportTcp,
                "Router rewrote the source protocol");
        require(dest->port == 80 && dest->type_ip && ! addresscontextIsAnyIp(dest),
                "Router rewrote the destination endpoint");
        require(addresscontextDestinationIsPinned(dest) == cases[i].pin &&
                    addresscontextIsResolverDns(dest) == cases[i].pin,
                "Router changed destination metadata");
        teardown(&f);
    }
}

static void testIneligibleProtocolCannotDelayUdp(void)
{
    // P rules out BitTorrent but could begin an HTTP method. A TLS prefix
    // rules out HTTP Upgrade even while TLS remains undecided.
    static const struct
    {
        const char *rules;
        const char *datagram;
        bool        sniff_http;
    } cases[] = {
        {"[{\"network\":\"tcp\",\"protocol\":\"http1\"},{\"network\":\"udp\",\"protocol\":\"bittorrent\"}]",
         "P",
         false},
        {"[{\"line-mark\":\"00000000000000000000000000000000\",\"protocol\":\"http1\"},{\"protocol\":\"bittorrent\"}]",
         "P",
         false},
        {"[{\"source-port\":443,\"protocol\":\"http1\"},{\"protocol\":\"bittorrent\"}]", "P", false},
        {"[{\"destination-port\":443,\"protocol\":\"http1\"},{\"protocol\":\"bittorrent\"}]", "P", false},
        {"[{\"resolver-dns\":true,\"protocol\":\"http1\"},{\"protocol\":\"bittorrent\"}]", "P", false},
        {"[{\"protocol\":[\"http1\",\"tls\"],\"attributes\":[\"http_upgrade_present\"]}]", "\x16", true},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].rules);
        router_fixture_t f;
        setupBeforeInit(&f, false, false, false, false);
        setTransportRules(&f, cases[i].rules, true);
        router_tstate_t *ts = tunnelGetState(f.router);
        ts->sniffing_modes  = cases[i].sniff_http ? kRouterSniffHttp1 : 0;
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportUdp);
        f.expected_transport  = kAddressContextTransportUdp;
        f.datagram_bytes[0]   = (const uint8_t *) cases[i].datagram;
        f.datagram_lengths[0] = 1;
        f.datagram_count      = 1;
        tunnelUpstreamInit(f.router, f.line);
        require(f.inits == 0, "eligible detector did not wait for payload");

        tunnelUpstreamPayload(f.router, f.line, payload(cases[i].datagram, 1, false, 0));
        require(f.inits == 1 && f.payloads == 1, "an impossible rule stalled a complete UDP request");
        requireTransparentRoute(&f);
        teardown(&f);
    }
}

static void testDeferredOfferReplay(bool sniffrouter, uint8_t selected_transport)
{
    static const uint8_t request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    const uint32_t       split     = 2;
    const uint32_t       length    = sizeof(request) - 1;
    router_fixture_t     f;
    setupBeforeInit(&f, sniffrouter, true, false, false);
    if (! sniffrouter)
    {
        setTransportRules(&f,
                          selected_transport == kAddressContextTransportUdp
                              ? "[{\"network\":\"udp\",\"protocol\":\"http1\"},{\"network\":\"tcp\"}]"
                              : "[{\"network\":\"tcp\",\"protocol\":\"http1\"},{\"network\":\"udp\"}]",
                          true);
    }
    address_context_t *dest = lineGetDestinationAddressContext(f.line);
    addresscontextSetTransportOffer(dest, kAddressContextTransportBoth);
    f.expected_transport = selected_transport;
    f.rewrite_transport =
        selected_transport == kAddressContextTransportUdp ? kAddressContextTransportTcp : kAddressContextTransportUdp;
    if (sniffrouter)
    {
        expect(&f, request, length, false, NULL);
    }
    else
    {
        f.datagram_bytes[0]   = request;
        f.datagram_lengths[0] = split;
        f.datagram_bytes[1]   = (const uint8_t *) "";
        f.datagram_bytes[2]   = request + split;
        f.datagram_lengths[2] = length - split;
        f.datagram_bytes[3]   = (const uint8_t *) "I";
        f.datagram_lengths[3] = 1;
        f.datagram_count      = 4;
        f.reenter_init        = true;
    }

    tunnelUpstreamInit(f.router, f.line);
    require(addresscontextGetTransportOffer(dest) ==
                (sniffrouter ? kAddressContextTransportTcp : kAddressContextTransportBoth),
            "router narrowed the offer at the wrong phase");
    tunnelUpstreamPayload(f.router, f.line, payload(request, split, false, 0));
    tunnelUpstreamPayload(f.router, f.line, payload("", 0, false, 0));
    require(f.inits == 0 && f.payloads == 0, "incomplete sniffed input committed early");
    tunnelUpstreamPayload(f.router, f.line, payload(request + split, length - split, false, 0));
    require(f.inits == 1 && f.payloads == (sniffrouter ? 1U : 4U),
            "replay did not follow the queue retaining the original input");
    teardown(&f);
}

static void testDatagramSelection(bool sniffrouter)
{
    testCaseSet("startup and reentrant datagrams keep one branch decision through a hold and rebind");
    router_fixture_t f;
    setupBeforeInit(&f, sniffrouter, true, false, false);
    if (! sniffrouter)
        setTransportRules(&f, "[{\"network\":\"udp\",\"protocol\":\"http1\"}]", true);
    routing_context_t *route = lineGetRoutingContext(f.line);
    require(addresscontextSetIpAddressPortProtocol(&route->src_ctx, "127.0.0.1", 123, IP_PROTO_UDP) &&
                addresscontextSetObservedDomain(&route->src_ctx, (const uint8_t *) "source.test", 11) &&
                addresscontextSetIpAddressPortProtocol(&route->dest_ctx, "192.0.2.1", 345, IP_PROTO_UDP),
            "invalid datagram endpoints");
    addresscontextSetDestinationPinned(&route->dest_ctx, true);
    route->local_listener_port = 567;
    route->peer_source_port    = 789;
    f.check_selection          = true;
    f.reenter_init             = true;
    f.reenter_empty            = true;
    f.reenter_payload          = true;
    f.datagram_count           = 5;
    f.datagram_bytes[0]        = (const uint8_t *) "G";
    f.datagram_bytes[1]        = (const uint8_t *) "ET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    f.datagram_bytes[2]        = (const uint8_t *) "I";
    f.datagram_bytes[3]        = (const uint8_t *) "";
    f.datagram_bytes[4]        = (const uint8_t *) "P";
    for (unsigned i = 0; i < f.datagram_count; ++i)
        f.datagram_lengths[i] = (uint32_t) strlen((const char *) f.datagram_bytes[i]);
    // A MuxServer child can carry UdpOverTcpServer -> Router -> FEC.
    // The creator binds uploads before Init and can move a parked suffix
    // to the detached budget when its parent closes.
    buffer_budget_t attached, detached;
    bufferbudgetInit(&attached, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    require(lineTryRebindBudget(f.prev, f.line, true, &attached, SIZE_MAX), "cannot bind initial upload budget");
    tunnelNextUpstreamInit(f.prev, f.line);
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelNextUpstreamPayload(f.prev, f.line, payload(f.datagram_bytes[i], f.datagram_lengths[i], false, 0));
        if (i == 0)
            require(f.inits == 0 && f.payloads == 0, "partial request did not wait for classification");
    }
    // The receiver held input after the first original. All subsequent
    // ordinary buffers, including the empty one, now belong to dispatch.
    requireTransparentRoute(&f);
    buffer_budget_cost_t cost = {0};
    for (unsigned i = 1; i < f.datagram_count; ++i)
    {
        buffer_pool_fit_t fit;
        require(bufferpoolQueryBestFit(lineGetBufferPool(f.line), f.datagram_lengths[i], kOnwardPadding, &fit),
                "cannot measure retained datagram");
        cost.bytes += f.datagram_lengths[i];
        cost.charge += fit.allocation_charge + tunnelQueuedEventSize();
    }
    require(f.payloads == 1 && tunnelConsumerPaused(f.prev, f.line, true) &&
                tunnelReceiverPayloadCount(f.expected_receiver, f.line, true) == f.datagram_count - 1 &&
                lineQueuedCost(f.line, true).charge == cost.charge && lineQueuedCost(f.line, true).bytes == cost.bytes,
            "held branch lost or mischarged the replay suffix");
    bufferbudgetInit(&detached, cost);
    require(! lineTryRebindBudget(f.prev, f.line, true, &detached, cost.charge - 1) &&
                ! bufferbudgetGetUsage(&detached).charge && bufferbudgetGetUsage(&attached).charge == cost.charge,
            "one-byte-short rebind disturbed the original charge");
    require(lineTryRebindBudget(f.prev, f.line, true, &detached, cost.charge) &&
                ! bufferbudgetGetUsage(&attached).charge && bufferbudgetGetUsage(&detached).charge == cost.charge,
            "exact-fit rebind lost the queued datagrams");
    tunnelReleaseUpstreamInput(f.expected_receiver, f.line);
    require(f.inits == 1 && f.payloads == f.datagram_count && ! tunnelConsumerPaused(f.prev, f.line, true) &&
                ! lineQueuedCost(f.line, true).charge && ! bufferbudgetGetUsage(&detached).charge &&
                ! bufferbudgetGetUsage(&detached).bytes,
            "datagram replay lost input, repeated branch Init or retained pressure or charge");
    teardown(&f);
}

static void testDatagramAdmission(void)
{
    testCaseSet("classification retains whole buffers up to both byte limits");
    const size_t byte_limit   = 2U * 1024U * 1024U;
    const size_t charge_limit = 4U * 1024U * 1024U;
    const size_t overhead     = sizeof(sbuf_t) + kSbufAllocationAlignment + kOnwardPadding;
    for (unsigned empty = 0; empty < 2; ++empty)
    {
        router_fixture_t f;
        setupBeforeInit(&f, true, false, true, false);
        address_context_t *dest = lineGetDestinationAddressContext(f.line);
        addresscontextDomainSetByString(dest, "classification-budget.test");
        addresscontextSetOnlyProtocol(dest, IP_PROTO_UDP);
        // Exercise RouterInput directly so the classifier cannot settle the batch early.
        router_input_t input;
        routerinputInit(&input);
        sbuf_t *buf = sbufCreateWithPadding(empty ? charge_limit - overhead : byte_limit, kOnwardPadding);
        if (! empty)
        {
            memoryZero(sbufGetMutablePtr(buf), byte_limit);
            sbufSetLength(buf, byte_limit);
        }
        const size_t charge = sbufGetQueueCharge(buf);
        require(charge == (empty ? charge_limit : byte_limit + overhead), "unexpected datagram geometry");
        require(routerinputDatagram(&input, f.line, buf, "Router") != NULL,
                "named destination reduced the datagram budget");
        require(routerinputDatagram(&input, f.line, payload("x", 1, false, 0), "Router") == NULL &&
                    bufferqueueGetEntryCount(&input.datagrams) == 1 && bufferqueueGetCharge(&input.datagrams) == charge,
                "datagram limit admitted excess input or disturbed the retained entry");
        routerinputDestroy(&input);
        require(bufferqueueGetCharge(&input.datagrams) == 0 && bufferqueueGetLength(&input.datagrams) == 0,
                "datagram cleanup retained a charge");
        teardown(&f);
    }
}

static void testInvalidOffer(bool sniffrouter)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        router_fixture_t f;
        setupBeforeInit(&f, sniffrouter, true, false, false);
        address_context_t *dest = lineGetDestinationAddressContext(f.line);
        if (mode == 0)
            addresscontextClearProtocols(dest);
        else if (mode == 1)
            addresscontextSetProtocol(dest, IP_PROTO_PACKET);
        else
        {
            addresscontextSetTransportOffer(dest, kAddressContextTransportBoth);
            addresscontextSetDestinationPinned(dest, true);
        }
        addresscontextSetOnlyProtocol(lineGetSourceAddressContext(f.line), IP_PROTO_TCP);
        tunnelUpstreamInit(f.router, f.line);
        require(! lineIsAlive(f.line) && f.inits == 0 && f.finishes == 1,
                "invalid destination transport reached a selected branch");
        teardown(&f);
    }
}

static void testStartupReplay(bool sniffrouter, bool target, bool metadata)
{
    router_fixture_t f;
    setupBeforeInit(&f, sniffrouter, target, ! metadata, false);
    f.record_startup  = true;
    f.reenter_init    = true;
    f.reenter_payload = true;
    tunnelUpstreamInit(f.router, f.line);
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    if (! metadata)
        tunnelUpstreamPayload(f.router, f.line, payload(request, sizeof(request) - 1, false, 0));
    const uint32_t prefix = metadata ? 0 : sizeof(request) - 1;
    require(f.startup_length == prefix + 2, "startup replay lost nested payload");
    require(metadata || memcmp(f.startup_bytes, request, prefix) == 0, "nested input overtook sniffed input");
    require(memcmp(f.startup_bytes + prefix, "IP", 2) == 0, "nested startup payload reordered");
    require(tunnelConsumerPaused(f.prev, f.line, true), "startup replay incorrectly required Resume");
    requireTransparentRoute(&f);
    teardown(&f);
}

static void testPendingPause(bool sniffrouter, bool target)
{
    static const struct
    {
        const char *early_signals;
        const char *init_signals;
        bool        paused;
        bool        nested_payload;
    } cases[] = {
        {"U", "", true, false},
        {"UU", "", true, false},
        {"UR", "", false, false},
        {"URU", "", true, false},
        {"R", "", false, false},
        {"U", "R", false, false},
        {"U", "U", true, false},
        {"U", "UU", true, false},
        {"U", "UR", false, false},
        {"U", "RU", true, false},
        {"U", "", true, true},
    };
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    const uint32_t    length    = sizeof(request) - 1;
    const uint32_t    split     = 12;

    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        router_fixture_t f;
        setup(&f, sniffrouter, target, true, false);
        f.record_startup   = true;
        f.record_callbacks = true;
        f.init_signals     = cases[i].init_signals;
        f.reenter_init     = cases[i].nested_payload;
        f.extra_input_in_init = cases[i].nested_payload;
        tunnelUpstreamPayload(f.router, f.line, payload(request, split, false, 0));
        sendUpstreamSignals(f.prev, f.line, cases[i].early_signals);
        require(f.inits == 0 && f.callback_count == 0, "pressure reached a branch before Init");
        tunnelUpstreamPayload(f.router, f.line, payload(request + split, length - split, false, 0));

        require(strcmp(f.callback_trace, cases[i].nested_payload ? "IiPPP" : "IiP") == 0,
                "startup callback order changed");
        require(tunnelConsumerPaused(f.expected_receiver, f.line, false) == cases[i].paused,
                "branch lost latest pressure");
        require(f.startup_length == length + (cases[i].nested_payload ? 2U : 0U), "pending Pause lost startup payload");
        require(memcmp(f.startup_bytes, request, length) == 0, "pending Pause reordered the classified input");
        if (cases[i].nested_payload)
            require(memcmp(f.startup_bytes + length, "IQ", 2) == 0, "pending Pause reordered nested startup input");
        requireTransparentRoute(&f);
        f.record_callbacks = false;
        repeatSignals(&f);
        teardown(&f);
    }
}

static void testPendingPauseBoundary(bool sniffrouter, bool target, bool during_init, bool delayed_finish)
{
    router_fixture_t f;
    setupRoute(&f, sniffrouter, target, true, false, delayed_finish);
    tunnelNextUpstreamInit(delayed_finish ? f.owner : f.prev, f.line);
    f.record_startup   = true;
    f.record_callbacks = true;
    f.reenter_init     = true;
    f.extra_input_in_init     = true;
    f.close_on_init    = during_init;
    f.close_after_extra_input = ! during_init;
    tunnelHoldPressure(f.prev, f.line, false);
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    sbuf_t           *buf       = payload(request, sizeof(request) - 1, false, 0);
    atomic_uint       disposed  = 0;
    watchBufferDisposal(buf, &disposed);
    line_t *line = f.line;
    tunnelUpstreamPayload(f.router, f.line, buf);

    if (delayed_finish)
        completeDelayedFinish(&f, during_init ? 1 : 2);
    require(strcmp(f.callback_trace, "IiF") == 0, "pending Pause continued after a terminal callback");
    require(f.inits == 1 && f.finishes == 1 && f.payloads == 0, "pending Pause leaked payload after Finish");
    require(atomic_load(&disposed) == 1, "pending Pause did not settle the classified input exactly once");
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "pending Pause leaked a line reference");
    require(! lineIsAlive(line) && ! lineTunnelIsAttached(line, f.router), "pending Pause left a retired line active");
    const uint8_t *state = lineGetState(line, f.router);
    for (uint32_t i = 0; i < f.router->lstate_size; ++i)
        require(state[i] == 0, "pending Pause retained state after Finish");
    teardown(&f);
}

static void testBorrowedFinish(bool sniffrouter, bool target, bool during_init)
{
    router_fixture_t f;
    setupRoute(&f, sniffrouter, target, true, false, true);
    tunnelNextUpstreamInit(f.owner, f.line);
    f.record_startup            = true;
    f.reenter_init              = true;
    f.close_on_init             = during_init;
    f.close_on_payload          = ! during_init;
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    tunnelUpstreamPayload(f.router, f.line, payload(request, sizeof(request) - 1, false, 0));
    completeDelayedFinish(&f, 1);
    require(f.finishes == 1 && f.payloads == (during_init ? 0U : 1U), "startup replay continued after borrowed Finish");
    require(! lineTunnelIsAttached(f.line, f.router), "closed router remained attached");
    const uint8_t *state = lineGetState(f.line, f.router);
    for (uint32_t i = 0; i < f.router->lstate_size; ++i)
        require(state[i] == 0, "borrowed Finish retained router state");
    teardown(&f);
}

static void testLargeStartup(bool sniffrouter, bool udp)
{
    router_fixture_t f;
    setupBeforeInit(&f, sniffrouter, false, true, false);
    if (udp)
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportUdp);
    tunnelUpstreamInit(f.router, f.line);
    f.record_startup = true;
    f.queued_input   = sbufCreateWithPadding(5U * 1024U * 1024U, kOnwardPadding);
    sbufWrite(f.queued_input, "I", 1);
    sbufSetLength(f.queued_input, 1);
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    tunnelUpstreamPayload(f.router, f.line, payload(request, sizeof(request) - 1, false, 0));
    require(lineIsAlive(f.line) && f.inits == 1 && f.payloads == 2 && ! f.finishes && f.queued_input == NULL &&
                f.startup_length == sizeof(request) && ! memcmp(f.startup_bytes, request, sizeof(request) - 1) &&
                f.startup_bytes[sizeof(request) - 1] == 'I',
            "input submitted during Init did not follow the original payload");
    teardown(&f);
}

static void testExplicitNextTarget(bool sniffrouter)
{
    router_fixture_t f;
    setupBeforeInit(&f, sniffrouter, true, true, false);
    f.expected_receiver = f.next;
    if (sniffrouter)
        ((sniffrouter_tstate_t *) tunnelGetState(f.router))->routes[0].tunnel = f.next;
    else
        ((router_tstate_t *) tunnelGetState(f.router))->rules[0].target_tunnel = f.next;
    tunnelUpstreamInit(f.router, f.line);
    tunnelHoldPressure(f.prev, f.line, false);
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    expect(&f, request, sizeof(request) - 1, false, NULL);
    tunnelUpstreamPayload(f.router, f.line, payload(request, sizeof(request) - 1, false, 0));
    require(tunnelConsumerPaused(f.expected_receiver, f.line, false), "explicit next target lost pending Pause");
    requireTransparentRoute(&f);
    repeatSignals(&f);
    require(f.downstream_ests == 2, "explicit route lost repeated downstream Est");
    teardown(&f);
}

static void testSelectedReaderDeparture(bool sniffrouter, bool upstream)
{
    router_fixture_t f;
    setup(&f, sniffrouter, true, true, false);
    f.hold_on_init              = true;
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    expect(&f, request, sizeof(request) - 1, false, NULL);
    tunnelUpstreamPayload(f.router, f.line, payload(request, sizeof(request) - 1, false, 0));
    requireTransparentRoute(&f);
    require(f.inits == 1 && ! f.payloads && tunnelReceiverPayloadPending(f.target, f.line, true) &&
                tunnelConsumerPaused(f.prev, f.line, true) && tunnelNeighborPayloadBlocked(f.prev, f.line, true),
            "the alternate route's Init gate did not hold startup data or block the writer");
    tunnelReleaseUpstreamInput(f.target, f.line);
    require(f.payloads == 1 && ! tunnelConsumerPaused(f.prev, f.line, true) &&
                ! tunnelNeighborPayloadBlocked(f.prev, f.line, true),
            "releasing the selected branch lost the replay or kept the writer blocked");

    tunnel_t *source    = upstream ? f.prev : f.target;
    f.expected_receiver = upstream ? f.target : f.prev;
    f.record_callbacks  = true;
    expect(&f, "X", 1, false, NULL);
    tunnelHoldInput(f.expected_receiver, f.line, upstream);
    require(tunnelNeighborPayloadBlocked(source, f.line, upstream) &&
                ! tunnelStreamReaderGone(source, f.line, upstream),
            "a live reader's gate was hidden or treated as departure");
    discard tunnelSubmitPayload(source, f.line, upstream, payload("X", 1, false, 0), NULL, NULL);

    // EOF seals the reader's edge while the earlier write still waits.
    // Its local Finish precedes the return Finish at the writer.
    tunnelCloseAfterInput(f.expected_receiver, f.line, upstream);
    require(tunnelReceiverPayloadPending(f.expected_receiver, f.line, upstream) &&
                ! tunnelOutputSealed(source, f.line, upstream) && tunnelStreamReaderGone(source, f.line, upstream) &&
                ! tunnelNeighborPayloadBlocked(source, f.line, upstream),
            "the selected route hid the departed reader or lost its pending write");
    tunnelReleaseInput(f.expected_receiver, f.line, upstream);
    require(! lineIsAlive(f.line) && ! f.line->aborting && strcmp(f.callback_trace, "PFF") == 0,
            "selected route lost the earlier write or Finish");
    teardown(&f);
}

static void testClose(bool sniffrouter, bool splice, unsigned mode)
{
    router_fixture_t f;
    setup(&f, sniffrouter, true, true, false);
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    sbuf_t           *buf       = payload(request, mode == 0 ? 4 : sizeof(request) - 1, splice, 0);
    atomic_uint       disposed  = 0;
    watchBufferDisposal(buf, &disposed);
    line_t *line = f.line;
    f.close_on_init    = mode == 1;
    f.close_on_payload = mode == 2;
    expect(&f, request, sizeof(request) - 1, false, NULL);
    tunnelUpstreamPayload(f.router, f.line, buf);
    if (mode == 0)
        tunnelCloseFrom(f.prev, f.line);
    require(! lineIsAlive(f.line), "Finish did not reach line owner");
    require(atomic_load(&disposed) == 1, "input buffer was not disposed exactly once on close");
    require(f.payloads == (mode == 2 ? 1U : 0U), "payload escaped a closed route");
    require(! lineIsAlive(line), "closed line remains logically alive");
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "route close leaked a line reference");
    const uint8_t *state = lineGetState(line, f.router);
    for (uint32_t i = 0; i < f.router->lstate_size; ++i)
        require(state[i] == 0, "route close did not clear line state");
    teardown(&f);
}

static void testLargeCompleteHeader(bool sniffrouter, bool tls)
{
    router_fixture_t f;
    setup(&f, sniffrouter, true, true, false);
    static const char start[] = "GET / HTTP/1.1\r\nX-Padding: ";
    static const char end[]   = "\r\nHost: route.test\r\n\r\nbody";
    const uint32_t    padding = 9000;
    uint32_t          length  = sizeof(start) - 1 + padding + sizeof(end) - 1;
    uint8_t          *request = memoryAllocate(length + 128);
    require(request != NULL, "allocate large header");
    if (tls)
        length = makeClientHello(request, padding);
    else
    {
        memoryCopy(request, start, sizeof(start) - 1);
        memorySet(request + sizeof(start) - 1, 'a', padding);
        memoryCopy(request + sizeof(start) - 1 + padding, end, sizeof(end) - 1);
    }
    expect(&f, request, length, false, NULL);
    tunnelUpstreamPayload(f.router, f.line, payload(request, length, false, 0));
    require(f.inits == 1 && f.payloads == 1, "complete header exceeding sniff window changed routing");
    memoryFree(request);
    teardown(&f);
}

static void testCapabilities(void)
{
    for (unsigned sniffrouter = 0; sniffrouter < 2; ++sniffrouter)
    {
        router_fixture_t f;
        setup(&f, sniffrouter != 0, false, true, sniffrouter == 0);
        require(f.node.flags == (kNodeFlagSupportsSplice | kNodeFlagStreamRelay),
                "router did not advertise splice and stream relay capabilities");
        if (! sniffrouter)
        {
            router_tstate_t *ts = tunnelGetState(f.router);
            require((ts->domain_resolver.flags & kNodeFlagSupportsSplice) != 0,
                    "Router cleared internal resolver splice capability");
        }
        teardown(&f);
    }
}

static void testSniffRouterUdpReplay(bool target, bool empty_first, unsigned close_mode, bool delayed_finish)
{
    router_fixture_t f;
    setupRoute(&f, true, target, true, false, delayed_finish);
    check_datagram_sniff_disposal = true;

    f.line->routing_context.dest_ctx.proto_tcp = false;
    f.line->routing_context.dest_ctx.proto_udp = true;
    static const uint8_t request[]             = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    const uint32_t       split                 = empty_first ? 0 : 12;
    f.datagram_bytes[0]                        = request;
    f.datagram_lengths[0]                      = split;
    f.datagram_bytes[1]                        = request + split;
    f.datagram_lengths[1]                      = sizeof(request) - 1U - split;
    f.datagram_bytes[2]                        = (const uint8_t *) "I";
    f.datagram_lengths[2]                      = 1;
    f.datagram_bytes[3]                        = (const uint8_t *) "";
    f.datagram_lengths[3]                      = 0;
    f.datagram_bytes[4]                        = (const uint8_t *) "P";
    f.datagram_lengths[4]                      = 1;
    f.datagram_count                           = 5;
    f.reenter_splice                           = WW_HAVE_SPLICE && ! empty_first;
    f.reenter_init = f.reenter_empty = f.reenter_payload = true;
    f.close_on_init                                      = close_mode == 1;
    f.close_on_payload                                   = close_mode == 2;
    tunnelNextUpstreamInit(delayed_finish ? f.owner : f.prev, f.line);
    tunnelUpstreamPayload(f.router, f.line, payload(request, split, false, 0));
    require(f.inits == 0 && f.payloads == 0, "incomplete UDP sniff input committed early");
    const sniffrouter_lstate_t *ls = lineGetState(f.line, f.router);
    require(ls->input.inspection == NULL && bufferqueueGetEntryCount(&ls->input.datagrams) == 1,
            "first UDP delivery should use the queue entry directly");
    tunnelUpstreamPayload(f.router, f.line, payload(request + split, sizeof(request) - 1U - split, false, 0));
    if (close_mode != 0)
    {
        if (delayed_finish)
            completeDelayedFinish(&f, close_mode == 1 ? 2 : 3);
        require(f.finishes == 1 && f.payloads == (close_mode == 1 ? 0U : 1U),
                "SniffRouter UDP replay continued after Finish");
        if (delayed_finish)
        {
            require(! lineIsAlive(f.line), "borrowed UDP Finish did not retire the line");
            const uint8_t *state = lineGetState(f.line, f.router);
            for (uint32_t i = 0; i < f.router->lstate_size; ++i)
                require(state[i] == 0, "borrowed UDP Finish retained line state");
        }
        else
            require(! lineIsAlive(f.line), "UDP Finish did not reach its owner");
    }
    else
    {
        require(f.payloads == f.datagram_count && f.inits == 1, "SniffRouter UDP replay lost a datagram");
        requireTransparentRoute(&f);
    }
    require(sniff_view_destroys != 0, "SniffRouter did not destroy its detached inspection view");
    teardown(&f);
}

static void testSniffRouterUdpLimits(void)
{
    for (unsigned mode = 0; mode < 2; ++mode)
    {
        router_fixture_t f;
        setupBeforeInit(&f, true, false, true, false);
        check_datagram_sniff_disposal = true;

        f.line->routing_context.dest_ctx.proto_tcp = false;
        f.line->routing_context.dest_ctx.proto_udp = true;
        tunnelUpstreamInit(f.router, f.line);
        line_t *line = f.line;
        if (mode == 0)
        {
            for (unsigned i = 0; i < 1024; ++i)
                tunnelUpstreamPayload(f.router, f.line, sbufCreateWithPadding(0, kOnwardPadding));
            require(lineIsAlive(f.line) && f.inits == 0, "SniffRouter empty UDP allowance was too small");
            tunnelUpstreamPayload(f.router, f.line, sbufCreateWithPadding(0, kOnwardPadding));
        }
        else
            tunnelUpstreamPayload(f.router, f.line, sbufCreateWithPadding(4U * 1024U * 1024U, kOnwardPadding));
        require(! lineIsAlive(line) && f.payloads == 0, "SniffRouter UDP retention overflow did not close the owner");
        require(f.inits == 0 && f.finishes == 1, "SniffRouter UDP overflow finished an uninitialized or missing side");
        require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "SniffRouter UDP overflow leaked a line reference");
        const uint8_t *state = lineGetState(line, f.router);
        for (uint32_t i = 0; i < f.router->lstate_size; ++i)
            require(state[i] == 0, "SniffRouter UDP overflow retained line state");
        require(sniff_view_destroys == (mode == 0 ? 1U : 0U),
                "only multi-datagram classification should own an inspection copy");
        teardown(&f);
    }
}

static void testSniffTimeoutSettings(void)
{
    static const struct
    {
        const char *json;
        int         expected_ms;
    } cases[] = {
        {"{}", 0},
        {"{\"sniff-timeout-ms\":1}", 1},
        {"{\"sniff-timeout-ms\":2147483647}", INT_MAX},
        {"{\"sniff-timeout-ms\":0}", -1},
        {"{\"sniff-timeout-ms\":-1}", -1},
        {"{\"sniff-timeout-ms\":1.5}", -1},
        {"{\"sniff-timeout-ms\":2147483648}", -1},
        {"{\"sniff-timeout-ms\":\"10\"}", -1},
        {"{\"sniff-timeout-ms\":null}", -1},
    };
    node_t node = nodeSniffRouterGet();
    node.next   = (char *) "default";
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].json);
        node.node_settings_json = cJSON_Parse(cases[i].json);
        require(node.node_settings_json != NULL, "invalid timeout test settings");
        tunnel_t *router = node.createHandle(&node);
        require((router != NULL) == (cases[i].expected_ms >= 0), "unexpected timeout setting acceptance");
        if (router != NULL)
        {
            const sniffrouter_tstate_t *ts = tunnelGetState(router);
            require(ts->sniff_timeout_ms == (uint32_t) cases[i].expected_ms, "wrong timeout setting");
            router->onDestroy(router, wwLifecycleStartupRollback());
        }
        cJSON_Delete(node.node_settings_json);
    }
    memoryFree(node.type);
}

static void testSniffDeadline(bool udp)
{
    testCaseSet(udp ? "UDP classification deadline" : "TCP classification deadline");
    wloop_t         *loop   = getWorkerLoop(0);
    const uint32_t   timers = loop->ntimers;
    router_fixture_t f;
    setupBeforeInit(&f, true, true, true, false);
    sniffrouter_tstate_t *ts = tunnelGetState(f.router);
    ts->sniff_timeout_ms     = 5;
    if (udp)
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportUdp);
    line_t *line = f.line;
    const sniffrouter_lstate_t *ls = lineGetState(line, f.router);
    tunnelUpstreamInit(f.router, line);
    require(! tunnelWakePending(&ls->sniff_timer), "deadline armed before any incomplete input");
    tunnelUpstreamPayload(f.router, line, payload("G", 1, false, 0));
    require(tunnelWakePending(&ls->sniff_timer) && loop->ntimers == timers + 1, "deadline was not armed");
    const uint64_t deadline = ls->sniff_timer.timer->next_timeout;
    tunnelUpstreamPayload(f.router, line, payload("ET ", 3, false, 0));
    require(tunnelWakePending(&ls->sniff_timer) && ls->sniff_timer.timer->next_timeout == deadline &&
                loop->ntimers == timers + 1,
            "second fragment moved or duplicated the deadline");

    atomicStoreRelaxed(&loop->status, WLOOP_STATUS_RUNNING);
    const uint64_t end = getHRTimeUs() + 500000;
    while (lineIsAlive(line) && getHRTimeUs() < end)
        require(wloopProcessEvents(loop, 5) >= 0, "deadline dispatch failed");
    atomicStoreRelaxed(&loop->status, WLOOP_STATUS_STOP);
    require(! lineIsAlive(line) && f.inits == 0 && f.payloads == 0 && f.finishes == 1,
            "deadline did not close only the owner");
    require(loop->ntimers == timers && atomicLoadU32Relaxed(&line->allocation_refs) == 1,
            "expired deadline retained resources");
    const uint8_t *state = lineGetState(line, f.router);
    for (uint32_t i = 0; i < f.router->lstate_size; ++i)
        require(state[i] == 0, "expired deadline retained router state");
    teardown(&f);
}

static void testSniffDeadlineCancellation(void)
{
    testCaseSet("classification deadline cancellation");
    wloop_t          *loop      = getWorkerLoop(0);
    const uint32_t    timers    = loop->ntimers;
    static const char request[] = "GET / HTTP/1.1\r\nHost: route.test\r\n\r\n";
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        router_fixture_t f;
        setupBeforeInit(&f, true, mode == 0, true, false);
        sniffrouter_tstate_t *ts = tunnelGetState(f.router);
        ts->sniff_timeout_ms     = 1000;
        tunnelUpstreamInit(f.router, f.line);
        tunnelUpstreamPayload(f.router, f.line, payload(request, 3, false, 0));
        require(loop->ntimers == timers + 1, "missing pending classification timer");
        if (mode != 2)
        {
            expect(&f, request, sizeof(request) - 1, false, NULL);
            tunnelUpstreamPayload(f.router, f.line, payload(request + 3, sizeof(request) - 4, false, 0));
            require(f.inits == 1 && f.payloads == 1 && f.timers_at_init == timers && loop->ntimers == timers,
                    "classification deadline survived until branch Init");
            requireTransparentRoute(&f);
        }
        teardown(&f);
        require(loop->ntimers == timers, "owner Finish retained deadline");
    }
}

static bool refuse_deadline;
wtimer_t   *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
wtimer_t   *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
wtimer_t   *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms)
{
    if (refuse_deadline)
    {
        refuse_deadline = false;
        return NULL;
    }
    return __real_wtimerAddDeadline(loop, cb, delay_ms);
}

static void testSniffDeadlineRefusal(void)
{
    testCaseSet("classification timer refusal during admission");
    router_fixture_t f;
    setupBeforeInit(&f, true, true, true, false);
    sniffrouter_tstate_t *ts = tunnelGetState(f.router);
    ts->sniff_timeout_ms     = 1000;
    tunnelUpstreamInit(f.router, f.line);
    refuse_deadline = true;
    tunnelUpstreamPayload(f.router, f.line, payload("G", 1, false, 0));
    require(! refuse_deadline && ! lineIsAlive(f.line) && f.inits == 0 && f.finishes == 1,
            "refused deadline left line waiting");
    teardown(&f);

    testCaseSet("quiescence prevents classification before timer admission");
    setupBeforeInit(&f, true, true, true, false);
    tunnelUpstreamInit(f.router, f.line);
    wloopBeginQuiesce(getWorkerLoop(0));
    tunnelUpstreamPayload(f.router, f.line, payload("G", 1, false, 0));
    require(lineIsAlive(f.line) && ! f.inits && ! f.finishes, "quiescence admitted classification");
    tunnelCloseFrom(f.prev, f.line);
    require(! lineIsAlive(f.line) && f.line->aborting && ! f.finishes, "shutdown retained a router slot");
    teardown(&f);
}

#ifdef ROUTER_ENABLE_QUIC_SNIFFING
static uint32_t readQuicDatagram(const char *name, uint8_t *bytes, size_t capacity)
{
    char path[1024];
    require(snprintf(path, sizeof(path), "%s/%s", ROUTER_QUIC_SNI_VECTOR_DIR, name) < (int) sizeof(path),
            "QUIC fixture path overflow");
    FILE *file = fopen(path, "rb");
    require(file != NULL, "open QUIC datagram fixture");
    const size_t length = fread(bytes, 1, capacity, file);
    require(! ferror(file) && feof(file), "read complete QUIC datagram fixture");
    require(fclose(file) == 0, "close QUIC datagram fixture");
    return (uint32_t) length;
}

static void testUdpReplay(bool target, bool metadata, unsigned close_mode)
{
    router_fixture_t f;
    setupBeforeInit(&f, false, target, ! metadata, false);
    check_datagram_sniff_disposal = true;

    f.line->routing_context.dest_ctx.proto_tcp = false;
    f.line->routing_context.dest_ctx.proto_udp = true;
    router_tstate_t *ts                        = tunnelGetState(f.router);
    ts->sniffing_modes                         = metadata ? 0 : kRouterSniffQuic;
    uint8_t        first[2048], second[2048];
    const uint32_t first_length  = readQuicDatagram("02_split_inside_host_part1.bin", first, sizeof(first));
    const uint32_t second_length = readQuicDatagram("02_split_inside_host_part2.bin", second, sizeof(second));
    unsigned       index         = 0;
    if (! metadata)
    {
        f.datagram_bytes[index]     = first;
        f.datagram_lengths[index++] = first_length;
        f.datagram_bytes[index]     = second;
        f.datagram_lengths[index++] = second_length;
    }
    f.datagram_bytes[index]     = (const uint8_t *) "I";
    f.datagram_lengths[index++] = 1;
    f.datagram_bytes[index]     = (const uint8_t *) "";
    f.datagram_lengths[index++] = 0;
    f.datagram_bytes[index]     = (const uint8_t *) "P";
    f.datagram_lengths[index++] = 1;
    f.datagram_count            = index;
    f.reenter_splice            = WW_HAVE_SPLICE && ! metadata;
    f.reenter_init = f.reenter_empty = f.reenter_payload = true;
    f.close_on_init                                      = close_mode == 1;
    f.close_on_payload                                   = close_mode == 2;
    tunnelUpstreamInit(f.router, f.line);
    if (! metadata)
    {
        tunnelUpstreamPayload(f.router, f.line, payload(first, first_length, false, 0));
        require(f.inits == 0 && f.payloads == 0, "partial QUIC handshake committed early");
        const router_lstate_t *ls = lineGetState(f.line, f.router);
        require(ls->input.inspection == NULL && bufferqueueGetEntryCount(&ls->input.datagrams) == 1,
                "Router copied the first datagram for inspection");
        tunnelUpstreamPayload(f.router, f.line, payload(second, second_length, false, 0));
    }
    if (close_mode != 0)
    {
        require(! lineIsAlive(f.line) && f.finishes == 1, "UDP startup Finish did not close the owner");
        require(f.payloads == (close_mode == 1 ? 0U : 1U), "UDP replay continued after Finish");
    }
    else
    {
        require(f.payloads == f.datagram_count && f.inits == 1, "UDP replay lost a datagram");
        requireTransparentRoute(&f);
    }
    require((sniff_view_destroys != 0) == ! metadata, "Router did not settle its detached inspection view");
    teardown(&f);
}

static void testUdpRetentionLimits(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        router_fixture_t f;
        setupBeforeInit(&f, false, false, true, false);
        check_datagram_sniff_disposal = true;

        f.line->routing_context.dest_ctx.proto_tcp                     = false;
        f.line->routing_context.dest_ctx.proto_udp                     = true;
        ((router_tstate_t *) tunnelGetState(f.router))->sniffing_modes = kRouterSniffQuic;
        tunnelUpstreamInit(f.router, f.line);
        line_t *line = f.line;
        if (mode == 0)
        {
            for (unsigned i = 0; i < 1024; ++i)
                tunnelUpstreamPayload(f.router, f.line, sbufCreateWithPadding(0, kOnwardPadding));
            require(lineIsAlive(f.line) && f.inits == 0, "empty datagrams exhausted entry allowance too soon");
            tunnelUpstreamPayload(f.router, f.line, sbufCreateWithPadding(0, kOnwardPadding));
        }
        else if (mode == 1)
        {
            // Retained allocation, not just the empty logical payload, must be bounded.
            tunnelUpstreamPayload(f.router, f.line, sbufCreateWithPadding(4U * 1024U * 1024U, kOnwardPadding));
        }
        else
        {
            // Close before a second datagram needs an inspection copy.
            uint8_t        bytes[2048];
            const uint32_t length = readQuicDatagram("02_split_inside_host_part1.bin", bytes, sizeof(bytes));
            tunnelUpstreamPayload(f.router, f.line, payload(bytes, length, false, 0));
            tunnelCloseFrom(f.prev, f.line);
        }
        require(! lineIsAlive(line) && f.inits == 0 && f.payloads == 0,
                "pending UDP retention did not settle without initializing a branch");
        require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "pending UDP retention leaked a line reference");
        const uint8_t *state = lineGetState(line, f.router);
        for (uint32_t i = 0; i < f.router->lstate_size; ++i)
            require(state[i] == 0, "pending UDP retention left line state after Finish");
        require(sniff_view_destroys == (mode == 0 ? 1U : 0U),
                "Router UDP refusal or Finish did not destroy its inspection view exactly once");
        teardown(&f);
    }
}
#endif

int main(void)
{
    testCaseSet("router_splice_test");
    twfRuntimeSetup();
    testSpliceInventoryInitialize(kOnwardPadding + 32);
    globalstateUpdateAllocationPadding(kOnwardPadding + 32);
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        for (unsigned sniffrouter = 0; sniffrouter < 2; ++sniffrouter)
        {
            for (unsigned tls = 0; tls < 2; ++tls)
            {
                testRouting(sniffrouter != 0, false, splice != 0, tls != 0);
                testRouting(sniffrouter != 0, true, splice != 0, tls != 0);
            }
            for (unsigned mode = 0; mode < 3; ++mode)
                testClose(sniffrouter != 0, splice != 0, mode);
        }
        testMetadataRouting(false, false, splice != 0);
        testMetadataRouting(false, true, splice != 0);
        testMetadataRouting(true, false, splice != 0);
    }
    for (unsigned sniffrouter = 0; sniffrouter < 2; ++sniffrouter)
    {
        testDeferredOfferReplay(sniffrouter != 0, kAddressContextTransportTcp);
        testInvalidOffer(sniffrouter != 0);
        testLargeCompleteHeader(sniffrouter != 0, false);
        testLargeCompleteHeader(sniffrouter != 0, true);
        testExplicitNextTarget(sniffrouter != 0);
        testSelectedReaderDeparture(sniffrouter != 0, false);
        testSelectedReaderDeparture(sniffrouter != 0, true);
        testLargeStartup(sniffrouter != 0, false);
        for (unsigned target = 0; target < 2; ++target)
        {
            testPendingPause(sniffrouter != 0, target != 0);
            for (unsigned borrowed = 0; borrowed < 2; ++borrowed)
            {
                testPendingPauseBoundary(sniffrouter != 0, target != 0, false, borrowed != 0);
                testPendingPauseBoundary(sniffrouter != 0, target != 0, true, borrowed != 0);
            }
            testStartupReplay(sniffrouter != 0, target != 0, false);
            if (! sniffrouter || ! target)
                testStartupReplay(sniffrouter != 0, target != 0, true);
            testBorrowedFinish(sniffrouter != 0, target != 0, true);
            testBorrowedFinish(sniffrouter != 0, target != 0, false);
        }
    }
    testDatagramSelection(false);
    testDatagramSelection(true);
    testDatagramAdmission();
    testOrderedOffers();
    testIneligibleProtocolCannotDelayUdp();
    testDeferredOfferReplay(false, kAddressContextTransportUdp);
    testCapabilities();
    for (unsigned target = 0; target < 2; ++target)
        for (unsigned empty_first = 0; empty_first < 2; ++empty_first)
            for (unsigned close_mode = 0; close_mode < 3; ++close_mode)
            {
                testSniffRouterUdpReplay(target != 0, empty_first != 0, close_mode, false);
                if (close_mode != 0)
                    testSniffRouterUdpReplay(target != 0, empty_first != 0, close_mode, true);
            }
    testLargeStartup(true, true);
    testSniffRouterUdpLimits();
#ifdef ROUTER_ENABLE_QUIC_SNIFFING
    testUdpRetentionLimits();
    for (unsigned target = 0; target < 2; ++target)
        for (unsigned metadata = 0; metadata < 2; ++metadata)
            for (unsigned close_mode = 0; close_mode < 3; ++close_mode)
                testUdpReplay(target != 0, metadata != 0, close_mode);
#endif
    testSniffTimeoutSettings();
    testSniffDeadline(false);
    testSniffDeadline(true);
    testSniffDeadlineCancellation();
    testSniffDeadlineRefusal();
    twfRuntimeTeardown();
    puts("Router and SniffRouter ordinary/splice payload tests passed");
    return 0;
}
