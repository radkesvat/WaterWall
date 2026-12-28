/* HeaderServer Est ordering with a worker-zero loop/pool and mock endpoints.
 * Delayed reverse callbacks cross worker yields. Checks repeated Est, nested input order,
 * close during Est, large queued input during Init, state/buffer reclamation,
 * protocol markers, metadata preservation and (WW_HAVE_SPLICE) split headers,
 * identity and PROXY modes via private pipes.
 * Failures use _Exit(1); requires the fixture's GNU wrappers.
 * CTest: waterwall.headerserver_est_ordering_unit. */
#include "HeaderServer/structure.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

static void headerSetup(est_fixture_t *f)
{
    estFixtureSetup(f, sizeof(headerserver_tstate_t), sizeof(headerserver_lstate_t));
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
    f->node->fnInitU    = headerserverTunnelUpstreamInit;
    f->node->fnFinishU     = headerserverTunnelUpstreamFinish;
    f->node->fnPayloadU = headerserverTunnelUpstreamPayload;
    f->node->onLineCleanup = headerserverCleanup;
}

static void headerSignals(est_fixture_t *f, line_t *l)
{
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelHoldPressure(f->prev, l, false);
        tunnelHoldPressure(f->next, l, true);
        twfRequire(tunnelConsumerPaused(f->prev, l, true) && tunnelConsumerPaused(f->next, l, false),
                   "HeaderServer lost bidirectional pressure");
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelReleaseDownstreamInput(f->prev, l);
        tunnelReleaseUpstreamInput(f->next, l);
        twfRequire(! tunnelConsumerPaused(f->prev, l, true) && ! tunnelConsumerPaused(f->next, l, false),
                   "HeaderServer retained bidirectional pressure");
    }
}

static void headerRequireTransparent(est_fixture_t *f)
{
    twfRequire(tunnelIsTransparentForLine(f->node, f->line), "HeaderServer stayed active after routing settled");
    twfRequire(! tunnelInputHasItem(f->node, f->line, true), "HeaderServer retained input across transparency");
    twfRequireLineStateZeroed(f->line, f->node, "HeaderServer retained state after handoff");
}

/* Est waits until the current upstream traversal has completed. */
static void initEst(est_fixture_t *f, line_t *l)
{
    tunnelPrevDownstreamEst(f->next, l);
    tunnelPrevDownstreamEst(f->next, l);
    twfRequire(f->est_count == 0, "Est interrupted upstream Init");
}

/* Est was queued during Init, ahead of C submitted during the original tail A. */
static void nestedInput(est_fixture_t *f, line_t *l)
{
    f->on_est = NULL;
    twfRequire(tunnelIsTransparentForLine(f->node, l) && f->up_len == 1 && f->up[0] == 'A',
               "Est overtook the initial replay or its handoff");
    headerSignals(f, l);
    tunnelUpstreamPayload(f->node, l, estBytes(l, "B", 1));
}

/* Forwarding A admits C behind the earlier Est calls. */
static void nestedAfterFirst(est_fixture_t *f, line_t *l)
{
    f->on_up = NULL;
    tunnelUpstreamPayload(f->node, l, estBytes(l, "C", 1));
}

/* The owning previous mock closes during Est; the held observation reference
 * allows postconditions without permitting later payload delivery. */
static void closeFromEst(est_fixture_t *f, line_t *l)
{
    tunnelCloseFrom(f->prev, l);
}

static void testInitialOrder(bool close)
{
    est_fixture_t f;
    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    f.on_init                                                         = initEst;
    f.on_est                                                          = close ? closeFromEst : nestedInput;
    f.on_up                                                           = nestedAfterFirst;
    tunnelUpstreamInit(f.node, f.line);
    const uint8_t input[] = {0x01, 0xbb, 'A'};
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input, sizeof(input)));
    twfRequire(f.init_count == 1 && f.est_count == (close ? 1U : 2U), "HeaderServer lost repeated Est");
    if (close)
        twfRequire(f.up_len == 2 && memoryCompare(f.up, "AC", 2) == 0 && f.up_finish_count == 1,
                   "owner close lost already admitted input or misdirected Finish");
    else
    {
        twfRequire(f.up_len == 3 && memoryCompare(f.up, "ACB", 3) == 0,
                   "HeaderServer nested Est input overtook original payload");
        headerRequireTransparent(&f);
        headerSignals(&f, f.line);
        tunnelDownstreamEst(f.node, f.line);
        twfRequire(f.est_count == 3, "transparent HeaderServer lost Est");
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(f.up_finish_count == 1, "transparent HeaderServer lost Finish");
    }
    twfRequireLineStateZeroed(f.line, f.node, "HeaderServer retained state after Finish");
    estFixtureDestroy(&f);
}

typedef enum header_startup_case_e
{
    kHeaderStartupPause,
    kHeaderStartupResumeBeforeInit,
    kHeaderStartupResumeInInit,
    kHeaderStartupPauseInInit,
    kHeaderStartupNestedPayload,
    kHeaderStartupCloseInPause,
    kHeaderStartupDelayedOwnerFinishInPause,
    kHeaderStartupCloseInInit,
    kHeaderStartupDelayedOwnerFinishInInit,
    kHeaderStartupHeaderOnly
} header_startup_case_t;

static header_startup_case_t header_startup_case;
static char                  header_startup_trace[16];
static size_t                header_startup_trace_length;

static void headerStartupEvent(char event)
{
    twfRequire(header_startup_trace_length + 1 < sizeof(header_startup_trace), "HeaderServer startup trace overflow");
    header_startup_trace[header_startup_trace_length++] = event;
    header_startup_trace[header_startup_trace_length]   = '\0';
}

static void closeReceiver(est_fixture_t *f, line_t *l)
{
    if (header_startup_case == kHeaderStartupDelayedOwnerFinishInPause ||
        header_startup_case == kHeaderStartupDelayedOwnerFinishInInit)
    {
        /* Fill one turn with earlier downstream work. The response and close must
         * survive HeaderServer's transition and reach its owner on the next turn. */
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(f->next, l);
    }
    tunnelPrevDownstreamPayload(f->next, l, estBytes(l, "R", 1));
    tunnelCloseFrom(f->next, l);
    twfRequire(! lineTunnelIsAttached(l, f->next) && lineIsAlive(l) && f->down_finish_count == 0,
               "next-side loss interrupted startup or left the receiver active");
}

static void headerStartupInit(est_fixture_t *f, line_t *l)
{
    headerStartupEvent('I');
    const bool held = tunnelConsumerPaused(f->next, l, false);
    twfRequire(held == (header_startup_case != kHeaderStartupResumeBeforeInit), "wrong inherited level at Init");
    if (header_startup_case == kHeaderStartupResumeInInit)
        tunnelReleaseDownstreamInput(f->prev, l);
    else if (header_startup_case == kHeaderStartupPauseInInit)
        tunnelHoldPressure(f->prev, l, false);
    else if (header_startup_case == kHeaderStartupNestedPayload)
    {
        tunnelUpstreamPayload(f->node, l, estBytes(l, "B", 1));
        tunnelUpstreamPayload(f->node, l, estBytes(l, "C", 1));
    }
    else if (header_startup_case == kHeaderStartupCloseInPause ||
             header_startup_case == kHeaderStartupDelayedOwnerFinishInPause ||
             header_startup_case == kHeaderStartupCloseInInit ||
             header_startup_case == kHeaderStartupDelayedOwnerFinishInInit)
    {
        if (header_startup_case == kHeaderStartupCloseInInit ||
            header_startup_case == kHeaderStartupDelayedOwnerFinishInInit)
            tunnelReleaseDownstreamInput(f->prev, l);
        closeReceiver(f, l);
        return;
    }
    twfRequire(tunnelConsumerPaused(f->next, l, false) == (held && header_startup_case != kHeaderStartupResumeInInit),
               "pressure changed too late during Init");
}

static void headerStartupPayload(est_fixture_t *f, line_t *l)
{
    headerStartupEvent('P');
    if (header_startup_case == kHeaderStartupNestedPayload && f->up_len == 1)
        tunnelUpstreamPayload(f->node, l, estBytes(l, "D", 1));
}

static void testStartupPause(void)
{
    const char *traces[] = {"IP", "IP", "IP", "IP", "IPPPP", "I", "I", "I", "I", "I"};
    for (unsigned scenario = 0; scenario <= kHeaderStartupHeaderOnly; ++scenario)
    {
        est_fixture_t f;
        headerSetup(&f);
        header_startup_case                                               = (header_startup_case_t) scenario;
        header_startup_trace_length                                       = 0;
        header_startup_trace[0]                                           = '\0';
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
        f.on_init                                                         = headerStartupInit;
        f.on_up                                                           = headerStartupPayload;
        const bool delayed_finish =
            scenario == kHeaderStartupDelayedOwnerFinishInPause || scenario == kHeaderStartupDelayedOwnerFinishInInit;
        tunnelNextUpstreamInit(f.prev, f.line);
        const uint8_t input[] = {0x01, 0xbb, 'A'};
        tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input, 1));
        tunnelHoldPressure(f.prev, f.line, false);
        tunnelHoldPressure(f.prev, f.line, false);
        if (scenario == kHeaderStartupResumeBeforeInit)
            tunnelReleaseDownstreamInput(f.prev, f.line);
        twfRequire(f.init_count == 0 && ! lineTunnelIsAttached(f.line, f.next),
                   "HeaderServer sent pressure to an uninitialized next");
        tunnelUpstreamPayload(
            f.node, f.line, estBytes(f.line, input + 1, scenario == kHeaderStartupHeaderOnly ? 1 : 2));
        twfRequire(stringCompare(header_startup_trace, traces[scenario]) == 0,
                   "HeaderServer lost, duplicated or reordered startup pressure");
        const bool owner_closed = scenario == kHeaderStartupCloseInPause || scenario == kHeaderStartupCloseInInit;
        twfRequire(lineIsAlive(f.line) == ! owner_closed, "HeaderServer startup close changed line ownership");
        if (delayed_finish)
        {
            twfRequire(f.down_len == 0 && f.down_finish_count == 0 && f.est_count == kTunnelDispatchQuantum &&
                           wloopDeferPending(&f.env.worker.dispatch.wake),
                       "startup response did not wait for a turn");
            headerRequireTransparent(&f);
            discard wloopProcessEvents(f.env.loop, 0);
        }
        if (owner_closed || delayed_finish)
        {
            twfRequire(! lineIsAlive(f.line) && f.up_len == 0 && f.up_finish_count == 0 && f.down_finish_count == 1 &&
                           f.down_len == 1 && f.down[0] == 'R',
                       "HeaderServer lost the final response, sent payload or reflected Finish after startup close");
            twfRequireLineStateZeroed(f.line, f.node, "HeaderServer startup close retained state");
        }
        else
        {
            const size_t expected_length = scenario == kHeaderStartupHeaderOnly      ? 0
                                           : scenario == kHeaderStartupNestedPayload ? 4
                                                                                     : 1;
            twfRequire(f.up_len == expected_length && memoryCompare(f.up, "ABCD", expected_length) == 0,
                       "HeaderServer startup pressure changed payload FIFO");
            headerRequireTransparent(&f);
            tunnelCloseFrom(f.prev, f.line);
        }
        estFixtureDestroy(&f);
    }
}

static bool overflow_during_init;

static void queueDuringHeaderInit(est_fixture_t *f, line_t *l)
{
    sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding((overflow_during_init ? 9U : 7U) << 20, 64));
    sbufSetLength(buf, 1);
    sbufWrite(buf, "B", 1);
    tunnelUpstreamPayload(f->node, l, buf);
    twfRequire(f->up_len == 0 &&
                   (overflow_during_init ? ! lineCanStartWork(l, f->node) : lineRunnableEventCount(l) == 1),
               "queued input interrupted header Init or missed its limit");
}

static void testLargeQueuedInput(void)
{
    for (unsigned mode = 0; mode < 2; ++mode)
    {
        overflow_during_init = mode != 0;
        est_fixture_t f;
        headerSetup(&f);
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
        f.on_init                                                         = queueDuringHeaderInit;
        tunnelUpstreamInit(f.node, f.line);
        const uint8_t input[] = {0x01, 0xbb, 'A'};
        tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input, sizeof(input)));
        if (overflow_during_init)
        {
            twfRequire(! lineIsAlive(f.line) && f.up_len == 0, "header tail escaped after dispatch overflow");
            twfRequireLineStateZeroed(f.line, f.node, "overflow retained header state");
        }
        else
        {
            twfRequire(f.up_len == 2 && memoryCompare(f.up, "AB", 2) == 0,
                       "HeaderServer lost or reordered a large queued allocation");
            headerRequireTransparent(&f);
            tunnelCloseFrom(f.prev, f.line);
        }
        estFixtureDestroy(&f);
    }
}

#if WW_HAVE_SPLICE
static sbuf_t *headerPipe(line_t *l, const void *data, uint32_t length, uint32_t prefix)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf  = bufferpoolGetSpliceBuffer(pool);
    twfRequire(buf != NULL && prefix <= length && prefix <= sbufGetHeadroom(buf), "header pipe geometry");
    const uint8_t *bytes = data;
    uint32_t       body  = length - prefix;
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], bytes + prefix, body) == (ssize_t) body,
               "populate header pipe");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    sbufShiftLeft(buf, prefix);
    memoryCopy(sbufGetMutablePtr(buf), bytes, prefix);
    return buf;
}

static sbuf_t *expected_header_identity;
static input_result_t headerCapture(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf      = inputTake(input);
    est_fixture_t *f        = estContext(t);
    bool           upstream = t == f->next;
    size_t        *length   = upstream ? &f->up_len : &f->down_len;
    uint8_t       *bytes    = upstream ? f->up : f->down;
    uint32_t       count    = sbufGetLength(buf);
    twfRequire(count <= sizeof(f->up) - *length, "header splice capture capacity");
    if (expected_header_identity != NULL)
        twfRequire(buf == expected_header_identity && sbufIsSplice(buf), "established HeaderServer replaced splice");
    sbufReadRangeToMemory(buf, bytes + *length, count);
    *length += count;
    lineReuseBuffer(l, buf);
    if (upstream && f->on_up != NULL)
        f->on_up(f, l);
    return kInputReady;
}

static void headerNestedInit(est_fixture_t *f, line_t *l)
{
    tunnelUpstreamPayload(f->node, l, headerPipe(l, "B", 1, 0));
}

static void headerNestedPayload(est_fixture_t *f, line_t *l)
{
    f->on_up = NULL;
    tunnelUpstreamPayload(f->node, l, headerPipe(l, "C", 1, 0));
}

static void headerConstantInit(est_fixture_t *f, line_t *l)
{
    twfRequire(lineCanStartWork(l, f->node) && lineGetDestinationAddressContext(l)->port == 443,
               "constant mode handed off before next Init or lost routing metadata");
    initEst(f, l);
    tunnelUpstreamPayload(f->node, l, headerPipe(l, "B", 1, 0));
}

static void testHeaderSplice(void)
{
    est_fixture_t f;
    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    f.next->fnPayloadU = f.prev->fnPayloadD = headerCapture;
    f.on_init                               = headerNestedInit;
    f.on_up                                 = headerNestedPayload;
    tunnelUpstreamInit(f.node, f.line);
    const uint8_t input[] = {0x01, 0xbb, 'A'};
    tunnelUpstreamPayload(f.node, f.line, headerPipe(f.line, input, 1, 0));
    twfRequire(f.init_count == 0, "split port header initialized next too early");
    tunnelUpstreamPayload(f.node, f.line, headerPipe(f.line, input + 1, 2, 1));
    twfRequire(f.init_count == 1 && f.up_len == 3 && memoryCompare(f.up, "ABC", 3) == 0,
               "HeaderServer splice header or reentry FIFO changed bytes");
    headerRequireTransparent(&f);
    expected_header_identity = headerPipe(f.line, "U", 1, 0);
    tunnelUpstreamPayload(f.node, f.line, expected_header_identity);
    expected_header_identity = headerPipe(f.line, "D", 1, 0);
    tunnelDownstreamPayload(f.node, f.line, expected_header_identity);
    expected_header_identity = NULL;
    twfRequire(f.up_len == 4 && f.up[3] == 'U' && f.down_len == 1 && f.down[0] == 'D',
               "HeaderServer changed established splice bytes");
    tunnelCloseFrom(f.prev, f.line);
    estFixtureDestroy(&f);

    for (unsigned version = 1; version <= 2; ++version)
    {
        headerSetup(&f);
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode =
            kHeaderServerOverrideModeProxyProtocolSourceFields;
        f.next->fnPayloadU = headerCapture;
        tunnelUpstreamInit(f.node, f.line);
        uint8_t  proxy[400] = {0};
        uint32_t length;
        if (version == 1)
        {
            const char header[] = "PROXY TCP4 192.0.2.1 198.51.100.1 1234 443\r\n";
            length              = sizeof(header) - 1;
            memoryCopy(proxy, header, length);
        }
        else
        {
            const uint8_t header[] = {13, 10, 13,  10, 0, 13, 10,  'Q', 'U', 'I', 'T', 10,   0x21, 0x11,
                                      0,  12, 192, 0,  2, 1,  198, 51,  100, 1,   4,   0xd2, 1,    0xbb};
            length                 = sizeof(header);
            memoryCopy(proxy, header, length);
        }
        memorySet(proxy + length, 'X', 300);
        tunnelUpstreamPayload(f.node, f.line, headerPipe(f.line, proxy, 5, 2));
        tunnelUpstreamPayload(f.node, f.line, headerPipe(f.line, proxy + 5, length + 300 - 5, 0));
        twfRequire(f.init_count == 1 && f.up_len == 300 && f.up[0] == 'X' && f.up[299] == 'X',
                   "PROXY splice header consumed coalesced payload");
        headerRequireTransparent(&f);
        tunnelCloseFrom(f.prev, f.line);
        estFixtureDestroy(&f);
    }

    headerSetup(&f);
    headerserver_tstate_t *ts = tunnelGetState(f.node);
    ts->override_mode         = kHeaderServerOverrideModeConstant;
    ts->constant_port         = 443;
    f.next->fnPayloadU = f.prev->fnPayloadD = headerCapture;
    f.on_init                               = headerConstantInit;
    tunnelUpstreamInit(f.node, f.line);
    headerRequireTransparent(&f);
    expected_header_identity = headerPipe(f.line, "K", 1, 0);
    tunnelUpstreamPayload(f.node, f.line, expected_header_identity);
    expected_header_identity = NULL;
    twfRequire(f.init_count == 1 && f.up_len == 2 && memoryCompare(f.up, "BK", 2) == 0,
               "constant mode lost nested or direct splice input");
    tunnelCloseFrom(f.prev, f.line);
    estFixtureDestroy(&f);

    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    tunnelUpstreamInit(f.node, f.line);
    const uint8_t invalid[] = {0, 0, 'X'};
    tunnelUpstreamPayload(f.node, f.line, headerPipe(f.line, invalid, sizeof(invalid), 1));
    twfRequire(! lineIsAlive(f.line) && f.init_count == 0 && f.down_finish_count == 1,
               "invalid splice header did not close through its owner");
    estFixtureDestroy(&f);
}
#endif

static address_context_t protocol_source, protocol_destination;

static void headerRequireContext(const address_context_t *actual, const address_context_t *expected)
{
    twfRequire(ipAddrEqualsExact(&actual->ip_address, &expected->ip_address) && actual->port == expected->port &&
                   actual->domain == expected->domain && actual->domain_len == expected->domain_len &&
                   actual->domain_strategy == expected->domain_strategy && actual->type_ip == expected->type_ip &&
                   actual->domain_constant == expected->domain_constant &&
                   actual->domain_resolved == expected->domain_resolved && actual->proto_tcp == expected->proto_tcp &&
                   actual->proto_udp == expected->proto_udp && actual->proto_icmp == expected->proto_icmp &&
                   actual->proto_packet == expected->proto_packet &&
                   actual->detected_protocols == expected->detected_protocols &&
                   addresscontextDestinationIsPinned(actual) == addresscontextDestinationIsPinned(expected) &&
                   addresscontextIsResolverDns(actual) == addresscontextIsResolverDns(expected),
               "protocol override changed unrelated address metadata");
}

static void headerProtocolContexts(line_t *l, uint8_t protocol)
{
    address_context_t *src  = lineGetSourceAddressContext(l);
    address_context_t *dest = lineGetDestinationAddressContext(l);
    twfRequire(addresscontextSetIpAddress(src, "2001:db8::1") && addresscontextSetIpAddress(dest, "198.51.100.2"),
               "protocol fixture endpoint setup");
    twfRequire(addresscontextSetObservedDomain(src, (const uint8_t *) "source.example", 14) &&
                   addresscontextSetObservedDomain(dest, (const uint8_t *) "destination.example", 19),
               "protocol fixture domain setup");
    src->port                = 1234;
    dest->port               = 443;
    src->domain_strategy     = kDsOnlyIpV6;
    dest->domain_strategy    = kDsPreferIpV4;
    src->detected_protocols  = kAddressContextProtocolTls;
    dest->detected_protocols = kAddressContextProtocolHttp1;
    addresscontextSetDestinationPinned(dest, true);
    addresscontextSetResolverDns(dest, true);
    addresscontextSetOnlyProtocol(src, IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);

    protocol_source      = *src;
    protocol_destination = *dest;
    addresscontextSetOnlyProtocol(&protocol_destination, protocol);
}

static void headerProtocolNextInit(est_fixture_t *f, line_t *l)
{
    headerRequireContext(lineGetSourceAddressContext(l), &protocol_source);
    headerRequireContext(lineGetDestinationAddressContext(l), &protocol_destination);
    initEst(f, l);
}

static sbuf_t *headerProtocolBytes(line_t *l, const void *data, uint32_t length, bool splice)
{
#if WW_HAVE_SPLICE
    if (splice)
        return headerPipe(l, data, length, 0);
#else
    discard splice;
#endif
    return estBytes(l, data, length);
}

static void testHeaderProtocol(void)
{
    const char   *settings[]  = {"{\"override\":\"dest_context->protocol\"}",
                                 "{\"override\":\"line->dest_ctx->protocol\"}"};
    const uint8_t protocols[] = {6, 17};
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        for (unsigned mode = 0; mode < 2; ++mode)
        {
            /* Header alone, coalesced data with reentrant ABC, and close in Init. */
            for (unsigned scenario = 0; scenario < 3; ++scenario)
            {
                est_fixture_t f;
                headerSetup(&f);
                cJSON *json = cJSON_Parse(settings[mode]);
                twfRequire(headerserverLoadSettings(tunnelGetState(f.node), json), "protocol override settings");
                cJSON_Delete(json);
                headerProtocolContexts(f.line, protocols[mode]);
                f.on_init = headerProtocolNextInit;
                f.on_est  = scenario == 1 ? nestedInput : scenario == 2 ? closeFromEst : NULL;
                f.on_up   = scenario == 1 ? nestedAfterFirst : NULL;
#if WW_HAVE_SPLICE
                if (splice)
                    f.next->fnPayloadU = f.prev->fnPayloadD = headerCapture;
#endif
                tunnelUpstreamInit(f.node, f.line);
                twfRequire(f.init_count == 0, "protocol HeaderServer initialized next before its marker");
                tunnelUpstreamPayload(f.node, f.line, headerProtocolBytes(f.line, "", 0, splice));
                twfRequire(f.init_count == 0, "empty payload completed a protocol marker");
                const uint8_t input[] = {protocols[mode], 'A'};
                tunnelUpstreamPayload(
                    f.node, f.line, headerProtocolBytes(f.line, input, scenario == 0 ? 1 : 2, splice));
                twfRequire(f.init_count == 1 && f.est_count == (scenario == 2 ? 1U : 2U),
                           "protocol marker changed ordered Init/Est delivery");
                if (scenario == 2)
                    twfRequire(! lineIsAlive(f.line) && f.up_len == 1 && f.up[0] == 'A' && f.up_finish_count == 1,
                               "Est close lost admitted data or missed Finish");
                else
                {
                    twfRequire(f.up_len == (scenario == 0 ? 0U : 3U) &&
                                   (scenario == 0 || memoryCompare(f.up, "ACB", 3) == 0),
                               "protocol marker leaked or nested input overtook initial data");
                    headerRequireTransparent(&f);
                    tunnelUpstreamPayload(f.node, f.line, headerProtocolBytes(f.line, "U", 1, splice));
                    tunnelDownstreamPayload(f.node, f.line, headerProtocolBytes(f.line, "D", 1, splice));
                    twfRequire(f.up[f.up_len - 1] == 'U' && f.down_len == 1 && f.down[0] == 'D',
                               "protocol handoff changed established payload");
                    tunnelCloseFrom(f.prev, f.line);
                    twfRequire(f.up_finish_count == 1 && f.down_finish_count == 0,
                               "protocol handoff changed Finish direction");
                }
                twfRequireLineStateZeroed(f.line, f.node, "protocol HeaderServer retained state after Finish");
                estFixtureDestroy(&f);
            }
        }

        const uint8_t invalid[] = {0, 1, 7, 16, 18, 255};
        for (unsigned i = 0; i < sizeof(invalid); ++i)
        {
            est_fixture_t f;
            headerSetup(&f);
            ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderProtocol;
            tunnelUpstreamInit(f.node, f.line);
            const uint8_t input[] = {invalid[i], 'X'};
            tunnelUpstreamPayload(f.node, f.line, headerProtocolBytes(f.line, input, sizeof(input), splice));
            twfRequire(! lineIsAlive(f.line) && f.init_count == 0 && f.up_finish_count == 0 &&
                           f.down_finish_count == 1 && f.up_len == 0,
                       "invalid protocol marker did not close only its initialized owner");
            twfRequireLineStateZeroed(f.line, f.node, "invalid protocol marker retained state");
            estFixtureDestroy(&f);
        }
    }

    for (unsigned downstream = 0; downstream < 2; ++downstream)
    {
        est_fixture_t f;
        headerSetup(&f);
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderProtocol;
        tunnelUpstreamInit(f.node, f.line);
        tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, "", 0));
        if (downstream)
        {
            /* No next participant exists before the marker. Malformed input
             * is a local close and can notify only the initialized owner. */
            tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, "X", 1));
        }
        else
            tunnelCloseFrom(f.prev, f.line);
        twfRequire(f.init_count == 0 && f.up_finish_count == 0 && f.down_finish_count == downstream,
                   "pending protocol Finish crossed an uninitialized direction");
        twfRequireLineStateZeroed(f.line, f.node, "pending protocol Finish retained state");
        estFixtureDestroy(&f);
    }
}

static const line_mark_t expected_mark = {.bytes = {0, 0xff, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}};

static void headerMarkNextInit(est_fixture_t *f, line_t *l)
{
    const line_mark_t *mark = lineGetMark(l);
    twfRequire(mark != NULL && memcmp(mark->bytes, expected_mark.bytes, kLineMarkSize) == 0,
               "branch Init missed the exact 16-byte mark");
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp,
               "line mark changed the carrier transport");
    initEst(f, l);
}

static void testHeaderMark(void)
{
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        est_fixture_t f;
        headerSetup(&f);
        cJSON *settings = cJSON_Parse("{\"override\":\"line-mark\"}");
        twfRequire(headerserverLoadSettings(tunnelGetState(f.node), settings), "line-mark override settings");
        cJSON_Delete(settings);
        f.on_init = headerMarkNextInit;
#if WW_HAVE_SPLICE
        if (splice)
            f.next->fnPayloadU = f.prev->fnPayloadD = headerCapture;
#endif
        const line_mark_t previous = {0};
        lineSetMark(f.line, &previous);
        tunnelUpstreamInit(f.node, f.line);
        tunnelUpstreamPayload(
            f.node, f.line, headerProtocolBytes(f.line, expected_mark.bytes, kLineMarkSize - 1, splice));
        twfRequire(f.init_count == 0 && memcmp(lineGetMark(f.line)->bytes, previous.bytes, kLineMarkSize) == 0,
                   "partial line mark published before the last byte");
        const uint8_t tail[] = {expected_mark.bytes[kLineMarkSize - 1], 'O', 'K'};
        tunnelUpstreamPayload(f.node, f.line, headerProtocolBytes(f.line, tail, sizeof(tail), splice));
        twfRequire(f.init_count == 1 && f.up_len == 2 && memcmp(f.up, "OK", 2) == 0,
                   "server replay lost the coalesced tail or exposed mark bytes");
        headerRequireTransparent(&f);
        tunnelCloseFrom(f.prev, f.line);
        estFixtureDestroy(&f);
    }
}

static unsigned startup_controls;
static void     queueStartup(tunnel_t *owner, line_t *trigger)
{
    est_fixture_t *f = estContext(owner);
    owner->fnEstD    = estEst;
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(owner, trigger);
    tunnelHoldPressure(owner, f->line, false);
    tunnelNextUpstreamInit(owner, f->line);
    for (unsigned i = 0; i < startup_controls; ++i)
        tunnelDownstreamEst(owner, f->line);
    const uint8_t input[] = {0x01, 0xbb, 'A'};
    tunnelNextUpstreamPayload(owner, f->line, estBytes(f->line, input, sizeof(input)));
    tunnelNextUpstreamPayload(owner, f->line, estBytes(f->line, "B", 1));
    twfRequire(! lineTunnelIsAttached(f->line, f->node), "companion Init nested into another line");
}

static void testQueuedStartup(void)
{
    // Both lines have work. One pass must reach the companion Init and
    // rotate after each event. Move the first upload across the yield.
    const unsigned turns = kTunnelDispatchQuantum / 2;
    for (unsigned i = turns - 3; i <= turns; ++i)
    {
        est_fixture_t f;
        headerSetup(&f);
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
        f.prev->fnEstD                                                    = queueStartup;
        startup_controls                                                  = i;
        line_t *trigger                                                   = twfObservedLine(f.prev);
        tunnelDownstreamEst(f.prev, trigger);
        const unsigned delivered = i + 1 < turns ? turns - i - 1 : 0;
        twfRequire(lineTunnelIsAttached(f.line, f.node) && f.init_count == (delivered != 0) && f.up_len == delivered &&
                       wloopDeferPending(&f.env.worker.dispatch.wake),
                   "startup did not straddle the expected worker yield");
        tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "C", 1));
        twfRequire(f.up_len == (delivered == 2 ? 3 : delivered), "new input overtook queued startup");
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(f.init_count == 1 && tunnelConsumerPaused(f.next, f.line, false) && f.up_len == 3 &&
                       memoryCompare(f.up, "ABC", 3) == 0 && lineGetDestinationAddressContext(f.line)->port == 443,
                   "queued Init, pending Pause or admitted input was lost");
        headerRequireTransparent(&f);
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(f.up_finish_count == 1, "lost Finish after worker yield");
        tunnelCloseFrom(f.prev, trigger);
        twfReleaseObservedLine(trigger);
        estFixtureDestroy(&f);
    }
}

static bool split_datagrams;
static unsigned datagram_count;

static void queueDatagrams(tunnel_t *owner, line_t *trigger)
{
    discard        trigger;
    est_fixture_t *f = estContext(owner);
    tunnelNextUpstreamInit(owner, f->line);
    tunnelNextUpstreamPayload(owner, f->line, estBytes(f->line, "A", 1));
    tunnelNextUpstreamPayload(owner, f->line, estBytes(f->line, "", 0));
    if (! split_datagrams)
        tunnelNextUpstreamPayload(owner, f->line, estBytes(f->line, "B", 1));
    twfRequire(f->init_count == 0 && f->up_len == 0, "UDP backend setup interrupted the current traversal");
}

static void selectDatagramPort(est_fixture_t *f, line_t *l)
{
    address_context_t *dest = lineGetDestinationAddressContext(l);
    twfRequire(f->init_count == 1 && dest->port == 443, "selector missed the constant port at Init");
    if (split_datagrams)
        addresscontextSetPort(dest, 8443);
}

static void checkDatagramPort(est_fixture_t *f, line_t *l)
{
    const address_context_t *dest = lineGetDestinationAddressContext(l);
    twfRequire(dest->port == (split_datagrams ? 8443 : 443) && dest->proto_udp && addresscontextIsIpv4(dest) &&
                   dest->ip_address.u_addr.ip4.addr == htonl(0x7f000001U),
               "UDP receiver lost the destination selected during Init");
    ++datagram_count;
    twfRequire(f->up_len == (datagram_count < 3 ? 1U : 2U), "UDP replay changed datagram boundaries");
}

static void testConstantDatagramPort(void)
{
    for (unsigned split = 0; split < 2; ++split)
    {
        est_fixture_t f;
        headerSetup(&f);
        headerserver_tstate_t *ts = tunnelGetState(f.node);
        ts->override_mode         = kHeaderServerOverrideModeConstant;
        ts->constant_port         = 443;
        f.prev->fnEstD            = queueDatagrams;
        f.on_init                 = selectDatagramPort;
        f.on_up                   = checkDatagramPort;
        split_datagrams           = split != 0;
        datagram_count            = 0;
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(f.line), "127.0.0.1", 9000, IP_PROTO_UDP),
                   "invalid test datagram destination");
        line_t *trigger = twfObservedLine(f.prev);
        tunnelDownstreamEst(f.prev, trigger);
        headerRequireTransparent(&f);
        if (split)
        {
            twfRequire(datagram_count == 2, "queued datagrams waited for later input");
            tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "B", 1));
        }
        twfRequire(f.init_count == 1 && datagram_count == 3 && f.up_len == 2 && memoryCompare(f.up, "AB", 2) == 0,
                   "constant UDP override lost a datagram");
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(f.up_finish_count == 1 && f.down_finish_count == 0, "UDP override reflected or lost Finish");
        twfRequireLineStateZeroed(f.line, f.node, "constant UDP override retained state");
        tunnelCloseFrom(f.prev, trigger);
        twfReleaseObservedLine(trigger);
        estFixtureDestroy(&f);
    }
}

static void testTruncatedHeader(void)
{
    est_fixture_t f;
    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode =
        kHeaderServerOverrideModeProxyProtocolSourceFields;
    tunnelNextUpstreamInit(f.prev, f.line);
    tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "PROXY ", 6));
    const size_t charge = lineInputCost(f.line, true).charge;
    for (unsigned i = 0; i < 10; ++i)
        tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "", 0));
    twfRequire(tunnelInputBytes(f.node, f.line, true) == 6 && lineInputCost(f.line, true).charge == charge,
               "empty input accumulated in the parser");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! lineInputCost(f.line, true).charge && f.init_count == 0 &&
                   f.up_finish_count == 0 && f.down_finish_count == 0,
               "truncated input initialized or finished an unused branch");
    estFixtureDestroy(&f);
}

static void testProxyOptions(void)
{
    const uint8_t header[]      = {13,   10,   13,  10, 0, 13, 10,  'Q', 'U', 'I', 'T', 10,   0x21, 0x11,
                                   0xff, 0xff, 192, 0,  2, 1,  198, 51,  100, 1,   4,   0xd2, 1,    0xbb};
    const uint8_t options[1024] = {0};
    for (unsigned complete = 0; complete < 2; ++complete)
    {
        est_fixture_t f;
        headerSetup(&f);
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode =
            kHeaderServerOverrideModeProxyProtocolSourceFields;
        tunnelNextUpstreamInit(f.prev, f.line);
        const uint16_t source_port = lineGetSourceAddressContext(f.line)->port;
        tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, header, sizeof(header)));
        size_t remaining = UINT16_MAX - kHeaderServerProxyProtocolV2Ipv4AddressSize;
        while (remaining > 1)
        {
            const size_t count = min(sizeof(options), remaining - 1);
            tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, options, count));
            twfRequire(f.init_count == 0 && ! lineInputCost(f.line, true).charge &&
                           lineGetSourceAddressContext(f.line)->port == source_port,
                       "v2 ignored fields accumulated or published the route before the last byte");
            remaining -= count;
        }
        if (complete)
        {
            tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "xA", 2));
            twfRequire(f.init_count == 1 && f.up_len == 1 && f.up[0] == 'A' &&
                           lineGetSourceAddressContext(f.line)->port == 1234,
                       "v2 options leaked into the application or hid the selected source");
            headerRequireTransparent(&f);
        }
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(! lineIsAlive(f.line) && f.line->aborting == ! complete && f.up_finish_count == complete,
                   "v2 options reached the wrong terminal state");
        estFixtureDestroy(&f);
    }
}

int main(void)
{
    TEST_RUN_CASE(testStartupPause);
    TEST_RUN_CASE(testQueuedStartup);
    TEST_RUN_CASE(testConstantDatagramPort);
    TEST_RUN_CASE(testTruncatedHeader);
    TEST_RUN_CASE(testProxyOptions);
    TEST_RUN_CASE(testHeaderProtocol);
    TEST_RUN_CASE(testHeaderMark);
    TEST_RUN_CASE(testLargeQueuedInput);
    twfSetCase("initial Est with nested input");
    testInitialOrder(false);
    twfSetCase("owner closes during Est");
    testInitialOrder(true);
#if WW_HAVE_SPLICE
    TEST_RUN_CASE(testHeaderSplice);
#endif
    return 0;
}
