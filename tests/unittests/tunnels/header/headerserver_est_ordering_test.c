/* HeaderServer Est ordering with a worker-zero loop/pool and mock endpoints.
 * A previous borrower can delay downstream Finish to the owner. Checks synchronous Est, nested ABC order,
 * close during Est, exact byte/charge reentry limits, state/buffer reclamation,
 * protocol markers, metadata preservation and (WW_HAVE_SPLICE) split headers,
 * identity and PROXY modes via private pipes.
 * Failures use _Exit(1); requires the fixture's GNU wrappers.
 * CTest: waterwall.headerserver_est_ordering_unit. */
#include "HeaderServer/structure.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"

static unsigned header_pauses[2], header_resumes[2];

static void headerPause(tunnel_t *t, line_t *l)
{
    discard l;
    ++header_pauses[t == estContext(t)->next];
}

static void headerResume(tunnel_t *t, line_t *l)
{
    discard l;
    ++header_resumes[t == estContext(t)->next];
}

static void headerSetup(est_fixture_t *f)
{
    estFixtureSetup(f, sizeof(headerserver_tstate_t), sizeof(headerserver_lstate_t));
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
    f->prev->chain_index = 0;
    f->node->chain_index = 1;
    f->next->chain_index = 2;
    f->node->fnInitU     = headerserverTunnelUpStreamInit;
    f->node->fnPayloadU  = headerserverTunnelUpStreamPayload;
    f->node->fnPayloadD  = headerserverTunnelDownStreamPayload;
    f->node->fnFinU      = headerserverTunnelUpStreamFinish;
    f->node->fnFinD      = headerserverTunnelDownStreamFinish;
    f->node->fnEstD      = headerserverTunnelDownStreamEst;
    f->node->fnPauseU    = headerserverTunnelUpStreamPause;
    f->node->fnResumeU   = headerserverTunnelUpStreamResume;
    f->node->fnPauseD    = headerserverTunnelDownStreamPause;
    f->node->fnResumeD   = headerserverTunnelDownStreamResume;
    f->prev->fnPauseD = f->next->fnPauseU = headerPause;
    f->prev->fnResumeD = f->next->fnResumeU = headerResume;
    memoryZero(header_pauses, sizeof(header_pauses));
    memoryZero(header_resumes, sizeof(header_resumes));
}

static void headerSignals(est_fixture_t *f, line_t *l)
{
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelUpStreamPause(f->node, l);
        tunnelDownStreamPause(f->node, l);
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelUpStreamResume(f->node, l);
        tunnelDownStreamResume(f->node, l);
    }
}

static void headerRequireBypassed(est_fixture_t *f)
{
    twfRequire(! tunnelIsActiveForLine(f->node, f->line), "HeaderServer stayed active after routing settled");
    twfRequireLineStateZeroed(f->line, f->node, "HeaderServer retained state after bypass");
}

/* Next reenters Est synchronously twice; both notifications must pass through. */
static void initEst(est_fixture_t *f, line_t *l)
{
    tunnelDownStreamEst(f->node, l);
    if (lineIsAlive(l))
        tunnelDownStreamEst(f->node, l);
}

/* Est admits B before the original A is forwarded; B must wait behind A. */
static void nestedInput(est_fixture_t *f, line_t *l)
{
    f->on_est = NULL;
    twfRequire(tunnelIsActiveForLine(f->node, l), "HeaderServer retired during initial routing");
    headerSignals(f, l);
    tunnelUpStreamPayload(f->node, l, estBytes(l, "B", 1));
}

/* Forwarding A admits C behind the already queued B. Clear the hook first. */
static void nestedAfterFirst(est_fixture_t *f, line_t *l)
{
    f->on_up = NULL;
    tunnelUpStreamPayload(f->node, l, estBytes(l, "C", 1));
}

/* The owning previous mock closes during Est; the held observation reference
 * allows postconditions without permitting later payload delivery. */
static void closeFromEst(est_fixture_t *f, line_t *l)
{
    tunnelUpStreamFin(f->node, l);
    lineDestroy(l);
}

static void testInitialOrder(bool close)
{
    est_fixture_t f;
    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    f.on_init                                                         = initEst;
    f.on_est                                                          = close ? closeFromEst : nestedInput;
    f.on_up                                                           = nestedAfterFirst;
    tunnelUpStreamInit(f.node, f.line);
    const uint8_t input[] = {0x01, 0xbb, 'A'};
    tunnelUpStreamPayload(f.node, f.line, estBytes(f.line, input, sizeof(input)));
    twfRequire(f.init_count == 1 && f.est_count == (close ? 1U : 2U), "HeaderServer lost synchronous Est");
    if (close)
        twfRequire(f.up_len == 0 && f.up_finish_count == 1, "HeaderServer sent initial data after Est close");
    else
    {
        twfRequire(f.up_len == 3 && memoryCompare(f.up, "ABC", 3) == 0,
                   "HeaderServer nested Est input overtook original payload");
        headerRequireBypassed(&f);
        headerSignals(&f, f.line);
        twfRequire(header_pauses[0] == 4 && header_pauses[1] == 4 && header_resumes[0] == 4 && header_resumes[1] == 4,
                   "HeaderServer suppressed repeated advisory signals before or after bypass");
        tunnelDownStreamEst(f.node, f.line);
        twfRequire(f.est_count == 3, "bypassed HeaderServer lost Est");
        tunnelUpStreamFin(f.node, f.line);
        twfRequire(f.up_finish_count == 1, "bypassed HeaderServer lost Finish");
        lineDestroy(f.line);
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

static void headerStartupDeferFinish(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    twfRequire(t == f->prev && l == f->line && f->down_finish_count == 0,
               "startup Finish used the wrong previous borrower or line");
    ++f->down_finish_count;
}

static void headerStartupOwnerFinish(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    twfRequire(t == f->prev->prev && l == f->line && f->down_finish_count == 1,
               "delayed startup Finish used the wrong owner or line");
    lineDestroy(l);
}

static void headerStartupInit(est_fixture_t *f, line_t *l)
{
    headerStartupEvent('I');
    if (header_startup_case == kHeaderStartupResumeInInit)
        tunnelUpStreamResume(f->node, l);
    else if (header_startup_case == kHeaderStartupPauseInInit)
        tunnelUpStreamPause(f->node, l);
    else if (header_startup_case == kHeaderStartupNestedPayload)
        tunnelUpStreamPayload(f->node, l, estBytes(l, "B", 1));
    else if (header_startup_case == kHeaderStartupCloseInInit ||
             header_startup_case == kHeaderStartupDelayedOwnerFinishInInit)
        tunnelPrevDownStreamFinish(f->next, l);
}

static void headerStartupPause(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    twfRequire(f->init_count == 1 && tunnelIsActiveForLine(f->node, l),
               "HeaderServer replayed Pause before Init or after bypass");
    headerPause(t, l);
    headerStartupEvent('U');
    if (header_startup_case == kHeaderStartupNestedPayload)
        tunnelUpStreamPayload(f->node, l, estBytes(l, "C", 1));
    else if (header_startup_case == kHeaderStartupCloseInPause ||
             header_startup_case == kHeaderStartupDelayedOwnerFinishInPause)
        tunnelPrevDownStreamFinish(t, l);
}

static void headerStartupResume(tunnel_t *t, line_t *l)
{
    headerResume(t, l);
    headerStartupEvent('R');
}

static void headerStartupPayload(est_fixture_t *f, line_t *l)
{
    headerStartupEvent('P');
    if (header_startup_case == kHeaderStartupNestedPayload && f->up_len == 1)
        tunnelUpStreamPayload(f->node, l, estBytes(l, "D", 1));
}

static void testStartupPause(void)
{
    const char *traces[] = {"IUP", "IP", "IRP", "IUP", "IUPPPP", "IU", "IU", "I", "I", "IU"};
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
        f.next->fnPauseU                                                  = headerStartupPause;
        f.next->fnResumeU                                                 = headerStartupResume;
        const bool delayed_finish =
            scenario == kHeaderStartupDelayedOwnerFinishInPause || scenario == kHeaderStartupDelayedOwnerFinishInInit;
        tunnel_t *owner = NULL;
        if (delayed_finish)
        {
            /* Keep the line active while a previous transform owes its owner Finish. */
            owner = tunnelCreate(NULL, sizeof(est_fixture_t *), 0);
            twfRequire(owner != NULL, "allocate owner behind previous borrower");
            owner->chain_index                        = 3;
            owner->fnFinD                             = headerStartupOwnerFinish;
            *(est_fixture_t **) tunnelGetState(owner) = &f;
            f.prev->fnFinD                            = headerStartupDeferFinish;
            tunnelBind(owner, f.prev);
        }
        tunnelNextUpStreamInit(delayed_finish ? owner : f.prev, f.line);
        const uint8_t input[] = {0x01, 0xbb, 'A'};
        tunnelUpStreamPayload(f.node, f.line, estBytes(f.line, input, 1));
        tunnelUpStreamPause(f.node, f.line);
        tunnelUpStreamPause(f.node, f.line);
        if (scenario == kHeaderStartupResumeBeforeInit)
            tunnelUpStreamResume(f.node, f.line);
        twfRequire(f.init_count == 0 && header_pauses[1] == 0 && header_resumes[1] == 0,
                   "HeaderServer sent pressure to an uninitialized next");
        tunnelUpStreamPayload(
            f.node, f.line, estBytes(f.line, input + 1, scenario == kHeaderStartupHeaderOnly ? 1 : 2));
        twfRequire(stringCompare(header_startup_trace, traces[scenario]) == 0,
                   "HeaderServer lost, duplicated or reordered startup pressure");
        const bool owner_closed = scenario == kHeaderStartupCloseInPause || scenario == kHeaderStartupCloseInInit;
        twfRequire(lineIsAlive(f.line) == ! owner_closed, "HeaderServer startup close changed line ownership");
        if (owner_closed || delayed_finish)
        {
            twfRequire(f.up_len == 0 && f.up_finish_count == 0 && f.down_finish_count == 1,
                       "HeaderServer sent payload or reflected Finish after startup close");
            twfRequireLineStateZeroed(f.line, f.node, "HeaderServer startup close retained state");
        }
        else
        {
            const size_t expected_length = scenario == kHeaderStartupHeaderOnly      ? 0
                                           : scenario == kHeaderStartupNestedPayload ? 4
                                                                                     : 1;
            twfRequire(f.up_len == expected_length && memoryCompare(f.up, "ABCD", expected_length) == 0,
                       "HeaderServer startup pressure changed payload FIFO");
            headerRequireBypassed(&f);
            tunnelUpStreamFin(f.node, f.line);
        }
        if (delayed_finish)
        {
            tunnelPrevDownStreamFinish(f.prev, f.line);
            twfRequire(! lineIsAlive(f.line), "owner returned from delayed Finish with a live line");
            tunnelDestroy(owner);
        }
        else if (lineIsAlive(f.line))
            lineDestroy(f.line);
        estFixtureDestroy(&f);
    }
}

static void overflowReentryBytes(est_fixture_t *f, line_t *l)
{
    sbuf_t *large = bufferpoolGetBestFit(lineGetBufferPool(l), kHeaderServerMaxReentryBytes, 16);
    sbufSetLength(large, kHeaderServerMaxReentryBytes);
    tunnelUpStreamPayload(f->node, l, large);
    headerserver_lstate_t *ls = lineGetState(l, f->node);
    twfRequire(bufferqueueGetLength(&ls->gate.pending) == kHeaderServerMaxReentryBytes,
               "HeaderServer rejected exact transient reentry byte limit");
    tunnelUpStreamPayload(f->node, l, estBytes(l, "X", 1));
}

static void overflowReentryCharge(est_fixture_t *f, line_t *l)
{
    sbuf_t *retained = twfTrackAcquired(sbufCreateWithPadding(kHeaderServerMaxReentryCharge - 128, 64));
    sbufSetLength(retained, 0);
    twfRequire(sbufGetQueueCharge(retained) == kHeaderServerMaxReentryCharge, "charge fixture geometry changed");
    tunnelUpStreamPayload(f->node, l, retained);
    headerserver_lstate_t *ls = lineGetState(l, f->node);
    twfRequire(bufferqueueGetCharge(&ls->gate.pending) == kHeaderServerMaxReentryCharge,
               "exact reentry charge limit rejected");
    tunnelUpStreamPayload(f->node, l, estBytes(l, "", 0));
}

static void testReentryLimit(est_inject_fn inject)
{
    est_fixture_t f;
    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    f.on_init                                                         = initEst;
    f.on_est                                                          = inject;
    tunnelUpStreamInit(f.node, f.line);
    const uint8_t input[] = {0x01, 0xbb, 'A'};
    tunnelUpStreamPayload(f.node, f.line, estBytes(f.line, input, sizeof(input)));
    twfRequire(! lineIsAlive(f.line) && f.up_finish_count == 1 && f.down_finish_count == 1 && f.up_len == 0,
               "HeaderServer reentry overflow did not close both directions and discard initial bytes");
    twfRequireLineStateZeroed(f.line, f.node, "HeaderServer reentry overflow retained state");
    estFixtureDestroy(&f);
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
static void    headerCapture(tunnel_t *t, line_t *l, sbuf_t *buf)
{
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
}

static void headerNestedInit(est_fixture_t *f, line_t *l)
{
    tunnelUpStreamPayload(f->node, l, headerPipe(l, "B", 1, 0));
}

static void headerNestedPayload(est_fixture_t *f, line_t *l)
{
    f->on_up = NULL;
    tunnelUpStreamPayload(f->node, l, headerPipe(l, "C", 1, 0));
}

static void headerConstantInit(est_fixture_t *f, line_t *l)
{
    headerRequireBypassed(f);
    twfRequire(lineGetDestinationAddressContext(l)->port == 443, "constant bypass lost routing metadata");
    initEst(f, l);
}

static void testHeaderSplice(void)
{
    est_fixture_t f;
    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    f.next->fnPayloadU = f.prev->fnPayloadD = headerCapture;
    f.on_init                               = headerNestedInit;
    f.on_up                                 = headerNestedPayload;
    tunnelUpStreamInit(f.node, f.line);
    const uint8_t input[] = {0x01, 0xbb, 'A'};
    tunnelUpStreamPayload(f.node, f.line, headerPipe(f.line, input, 1, 0));
    twfRequire(f.init_count == 0, "split port header initialized next too early");
    tunnelUpStreamPayload(f.node, f.line, headerPipe(f.line, input + 1, 2, 1));
    twfRequire(f.init_count == 1 && f.up_len == 3 && memoryCompare(f.up, "ABC", 3) == 0,
               "HeaderServer splice header or reentry FIFO changed bytes");
    headerRequireBypassed(&f);
    expected_header_identity = headerPipe(f.line, "U", 1, 0);
    tunnelUpStreamPayload(f.node, f.line, expected_header_identity);
    expected_header_identity = headerPipe(f.line, "D", 1, 0);
    tunnelDownStreamPayload(f.node, f.line, expected_header_identity);
    expected_header_identity = NULL;
    twfRequire(f.up_len == 4 && f.up[3] == 'U' && f.down_len == 1 && f.down[0] == 'D',
               "HeaderServer changed established splice bytes");
    tunnelUpStreamFin(f.node, f.line);
    lineDestroy(f.line);
    estFixtureDestroy(&f);

    for (unsigned version = 1; version <= 2; ++version)
    {
        headerSetup(&f);
        ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode =
            kHeaderServerOverrideModeProxyProtocolSourceFields;
        tunnelUpStreamInit(f.node, f.line);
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
        tunnelUpStreamPayload(f.node, f.line, headerPipe(f.line, proxy, 5, 2));
        tunnelUpStreamPayload(f.node, f.line, headerPipe(f.line, proxy + 5, length + 300 - 5, 0));
        twfRequire(f.init_count == 1 && f.up_len == 300 && f.up[0] == 'X' && f.up[299] == 'X',
                   "PROXY splice header consumed coalesced payload");
        headerRequireBypassed(&f);
        tunnelUpStreamFin(f.node, f.line);
        lineDestroy(f.line);
        estFixtureDestroy(&f);
    }

    headerSetup(&f);
    headerserver_tstate_t *ts = tunnelGetState(f.node);
    ts->override_mode         = kHeaderServerOverrideModeConstant;
    ts->constant_port         = 443;
    f.next->fnPayloadU = f.prev->fnPayloadD = headerCapture;
    f.on_init                               = headerConstantInit;
    tunnelUpStreamInit(f.node, f.line);
    headerRequireBypassed(&f);
    expected_header_identity = headerPipe(f.line, "K", 1, 0);
    tunnelUpStreamPayload(f.node, f.line, expected_header_identity);
    expected_header_identity = NULL;
    twfRequire(f.init_count == 1 && f.up_len == 1 && f.up[0] == 'K', "constant mode inspected splice input");
    tunnelUpStreamFin(f.node, f.line);
    lineDestroy(f.line);
    estFixtureDestroy(&f);

    headerSetup(&f);
    ((headerserver_tstate_t *) tunnelGetState(f.node))->override_mode = kHeaderServerOverrideModeHeaderPort;
    tunnelUpStreamInit(f.node, f.line);
    const uint8_t invalid[] = {0, 0, 'X'};
    tunnelUpStreamPayload(f.node, f.line, headerPipe(f.line, invalid, sizeof(invalid), 1));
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
                tunnelUpStreamInit(f.node, f.line);
                twfRequire(f.init_count == 0, "protocol HeaderServer initialized next before its marker");
                tunnelUpStreamPayload(f.node, f.line, headerProtocolBytes(f.line, "", 0, splice));
                twfRequire(f.init_count == 0, "empty payload completed a protocol marker");
                const uint8_t input[] = {protocols[mode], 'A'};
                tunnelUpStreamPayload(
                    f.node, f.line, headerProtocolBytes(f.line, input, scenario == 0 ? 1 : 2, splice));
                twfRequire(f.init_count == 1 && f.est_count == (scenario == 2 ? 1U : 2U),
                           "protocol marker changed synchronous Init/Est delivery");
                if (scenario == 2)
                    twfRequire(! lineIsAlive(f.line) && f.up_len == 0 && f.up_finish_count == 1,
                               "protocol HeaderServer sent data after close during Init");
                else
                {
                    twfRequire(f.up_len == (scenario == 0 ? 0U : 3U) &&
                                   (scenario == 0 || memoryCompare(f.up, "ABC", 3) == 0),
                               "protocol marker leaked or nested input overtook initial data");
                    headerRequireBypassed(&f);
                    tunnelUpStreamPayload(f.node, f.line, headerProtocolBytes(f.line, "U", 1, splice));
                    tunnelDownStreamPayload(f.node, f.line, headerProtocolBytes(f.line, "D", 1, splice));
                    twfRequire(f.up[f.up_len - 1] == 'U' && f.down_len == 1 && f.down[0] == 'D',
                               "protocol bypass changed established payload");
                    tunnelUpStreamFin(f.node, f.line);
                    twfRequire(f.up_finish_count == 1 && f.down_finish_count == 0,
                               "protocol bypass changed Finish direction");
                    lineDestroy(f.line);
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
            tunnelUpStreamInit(f.node, f.line);
            const uint8_t input[] = {invalid[i], 'X'};
            tunnelUpStreamPayload(f.node, f.line, headerProtocolBytes(f.line, input, sizeof(input), splice));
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
        tunnelUpStreamInit(f.node, f.line);
        tunnelUpStreamPayload(f.node, f.line, estBytes(f.line, "", 0));
        if (downstream)
            tunnelDownStreamFin(f.node, f.line);
        else
        {
            tunnelUpStreamFin(f.node, f.line);
            lineDestroy(f.line);
        }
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
        tunnelUpStreamInit(f.node, f.line);
        tunnelUpStreamPayload(
            f.node, f.line, headerProtocolBytes(f.line, expected_mark.bytes, kLineMarkSize - 1, splice));
        twfRequire(f.init_count == 0 && memcmp(lineGetMark(f.line)->bytes, previous.bytes, kLineMarkSize) == 0,
                   "partial line mark published before the last byte");
        const uint8_t tail[] = {expected_mark.bytes[kLineMarkSize - 1], 'O', 'K'};
        tunnelUpStreamPayload(f.node, f.line, headerProtocolBytes(f.line, tail, sizeof(tail), splice));
        twfRequire(f.init_count == 1 && f.up_len == 2 && memcmp(f.up, "OK", 2) == 0,
                   "server replay lost the coalesced tail or exposed mark bytes");
        headerRequireBypassed(&f);
        tunnelUpStreamFin(f.node, f.line);
        lineDestroy(f.line);
        estFixtureDestroy(&f);
    }
}

int main(void)
{
    TEST_RUN_CASE(testStartupPause);
    TEST_RUN_CASE(testHeaderProtocol);
    TEST_RUN_CASE(testHeaderMark);
    twfSetCase("reentry byte limit");
    testReentryLimit(overflowReentryBytes);
    twfSetCase("reentry charge limit");
    testReentryLimit(overflowReentryCharge);
    twfSetCase("initial Est with nested input");
    testInitialOrder(false);
    twfSetCase("owner closes during Est");
    testInitialOrder(true);
#if WW_HAVE_SPLICE
    TEST_RUN_CASE(testHeaderSplice);
#endif
    return 0;
}
