/*
 * Covers: easy nodes splice header; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Cases: one-time port/PROXY headers, TCP/UDP context snapshots across reentrant Init,
 * invalid transport flags, transparent forwarding and Finish with ordinary/splice buffers.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.easy_nodes_splice_unit
 */
#include "HeaderClient/interface.h"
#include "HeaderClient/structure.h"
#include "easy_nodes_splice_fixture.h"
#include "fixtures/managed_lines.h"
#include <stdarg.h>

static bool fail_header;
int         __wrap_snprintf(char *output, size_t size, const char *format, ...);
int         __wrap_snprintf(char *output, size_t size, const char *format, ...)
{
    if (fail_header && strncmp(format, "PROXY ", 6) == 0)
        return -1;
    va_list args;
    va_start(args, format);
    int result = vsnprintf(output, size, format, args);
    va_end(args);
    return result;
}

/* Optimized glibc builds fortify snprintf; inject the same formatting failure there. */
int __wrap___snprintf_chk(char *output, size_t size, int flag, size_t object_size, const char *format, ...);
int __wrap___snprintf_chk(char *output, size_t size, int flag, size_t object_size, const char *format, ...)
{
    discard flag;
    discard object_size;
    if (fail_header && strncmp(format, "PROXY ", 6) == 0)
        return -1;
    va_list args;
    va_start(args, format);
    int result = vsnprintf(output, size, format, args);
    va_end(args);
    return result;
}

static easy_fixture_t *protocol_fixture;
static bool            protocol_reenter, protocol_splice;
static uint8_t         protocol_expected[8];
static unsigned        header_init_count;

static void headerRequireCleared(easy_fixture_t *f, line_t *l)
{
    const uint8_t *state = lineGetState(l, f->node);
    for (uint32_t i = 0; i < f->node->lstate_size; ++i)
        easyRequire(state[i] == 0, "HeaderClient retained protocol state");
}

static void headerRequireTcpInit(tunnel_t *t, line_t *l)
{
    discard t;
    ++header_init_count;
    easyRequire(addresscontextClassifyTransport(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp,
                "HeaderClient did not publish TCP before next Init");
}

/* A connector may rewrite either context and submit data synchronously in Init. */
static void headerProtocolNextInit(tunnel_t *t, line_t *l)
{
    headerRequireTcpInit(t, l);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(l), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_UDP);
    if (protocol_reenter)
    {
        sbuf_t *buf = easyPayload(protocol_splice);
        easyExpect(protocol_fixture, buf, protocol_expected, sizeof(protocol_expected), 4);
        tunnelUpstreamPayload(protocol_fixture->node, l, buf);
    }
}

static void headerProtocolCloseDuringInit(tunnel_t *t, line_t *l)
{
    ++header_init_count;
    tunnelCloseFrom(t, l);
}

static void testHeaderProtocol(bool splice)
{
    const char *settings[] = {"{\"data\":\"src_context->protocol\"}",
                              "{\"data\":\"dest_context->protocol\"}",
                              "{\"data\":\"line->src_ctx->protocol\"}",
                              "{\"data\":\"line->dest_ctx->protocol\"}"};
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        for (unsigned reenter = 0; reenter < 2; ++reenter)
        {
            node_t node             = nodeHeaderClientGet();
            node.node_settings_json = cJSON_Parse(settings[mode]);
            easy_fixture_t f;
            easySetup(&f, node.createHandle(&node));
            easyRequire(f.node->lstate_size >= sizeof(headerclient_lstate_t), "protocol snapshot needs line storage");
            const uint8_t source_protocol = reenter ? IP_PROTO_UDP : IP_PROTO_TCP;
            addresscontextSetOnlyProtocol(lineGetSourceAddressContext(f.line), source_protocol);
            const uint8_t destination_offer = reenter     ? kAddressContextTransportBoth
                                              : mode == 1 ? kAddressContextTransportUdp
                                                          : kAddressContextTransportTcp;
            addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), destination_offer);
            protocol_fixture     = &f;
            protocol_reenter     = reenter;
            protocol_splice      = splice;
            header_init_count    = 0;
            protocol_expected[0] = mode % 2 == 0                                      ? source_protocol
                                   : destination_offer == kAddressContextTransportUdp ? IP_PROTO_UDP
                                                                                      : IP_PROTO_TCP;
            memoryCopy(protocol_expected + 1, "prebody", 7);
            f.next->fnInitU = headerProtocolNextInit;
            tunnelNextUpstreamInit(f.prev, f.line);
            easyRequire(header_init_count == 1, "protocol mode did not initialize next");
            if (! reenter)
            {
                sbuf_t *buf = easyPayload(splice);
                easyExpect(&f, buf, protocol_expected, sizeof(protocol_expected), 4);
                tunnelUpstreamPayload(f.node, f.line, buf);
            }
            easyRequire(f.expected == NULL && f.upstream == 1, "protocol header was not the Init snapshot");
            easyRequire(tunnelIsTransparentForLine(f.node, f.line), "protocol HeaderClient did not become transparent");
            headerRequireCleared(&f, f.line);
            sbuf_t *buf = easyPayload(splice);
            easyExpect(&f, buf, "prebody", 7, 3);
            tunnelUpstreamPayload(f.node, f.line, buf);
            easyRequire(f.expected == NULL && f.upstream == 2, "protocol header repeated");
            tunnelCloseFrom(f.next, f.line);
            easyRequire(! lineIsAlive(f.line) && f.finishes == 1, "protocol relay lost Finish");
            easyTeardown(&f);
            cJSON_Delete(node.node_settings_json);
            memoryFree(node.type);
        }
    }

    /* The selected context is authoritative: even valid flags in the other
     * context cannot rescue missing, ambiguous or unsupported selections. */
    const uint8_t invalid_flags[] = {0, 3, 4, 8, 5, 10, 15};
    for (unsigned mode = 0; mode < 2; ++mode)
    {
        for (unsigned i = 0; i < sizeof(invalid_flags); ++i)
        {
            if (mode == 1 && invalid_flags[i] == 3)
                continue;
            node_t node             = nodeHeaderClientGet();
            node.node_settings_json = cJSON_Parse(settings[mode]);
            easy_fixture_t f;
            easySetup(&f, node.createHandle(&node));
            addresscontextSetOnlyProtocol(lineGetSourceAddressContext(f.line), IP_PROTO_TCP);
            address_context_t *selected =
                mode == 0 ? lineGetSourceAddressContext(f.line) : lineGetDestinationAddressContext(f.line);
            selected->proto_tcp    = (invalid_flags[i] & 1) != 0;
            selected->proto_udp    = (invalid_flags[i] & 2) != 0;
            selected->proto_icmp   = (invalid_flags[i] & 4) != 0;
            selected->proto_packet = (invalid_flags[i] & 8) != 0;
            protocol_fixture       = &f;
            header_init_count      = 0;
            f.next->fnInitU        = headerProtocolNextInit;

            tunnelNextUpstreamInit(f.prev, f.line);
            easyRequire(! lineIsAlive(f.line) && f.finishes == 1 && header_init_count == 0 && f.upstream == 0,
                        "invalid protocol did not close only its initialized owner");
            headerRequireCleared(&f, f.line);

            easyTeardown(&f);
            cJSON_Delete(node.node_settings_json);
            memoryFree(node.type);
        }
    }

    /* Both Finish directions must release a captured marker even without data. */
    for (unsigned close = 0; close < 3; ++close)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse(settings[1]);
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        protocol_fixture  = &f;
        header_init_count = 0;
        if (close == 2)
            f.next->fnInitU = headerProtocolCloseDuringInit;

        tunnelNextUpstreamInit(f.prev, f.line);
        if (close == 0)
        {
            tunnelCloseFrom(f.prev, f.line);
            easyRequire(f.finishes == 1, "upstream protocol Finish changed direction");
        }
        else if (close == 1)
            tunnelCloseFrom(f.next, f.line);
        easyRequire(! lineIsAlive(f.line) && f.finishes == 1 && f.upstream == 0,
                    "protocol Finish before payload did not close cleanly");
        headerRequireCleared(&f, f.line);

        easyTeardown(&f);
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
    protocol_fixture = NULL;
}

static const line_mark_t  inherited_mark = {.bytes = {1, 0, 2, 0xff, 0x42}};
static const line_mark_t  zero_mark      = {0};
static const line_mark_t *expected_mark;

static void headerMarkNextInit(tunnel_t *t, line_t *l)
{
    headerRequireTcpInit(t, l);
    const line_mark_t *mark = lineGetMark(l);
    easyRequire(mark != NULL && memcmp(mark->bytes, expected_mark->bytes, kLineMarkSize) == 0,
                "next Init did not see the selected line mark");
    // A receiver may change the mark before the client's first payload arrives.
    const line_mark_t changed = {.bytes = {0xac}};
    lineSetMark(l, &changed);
}

static void testHeaderMark(bool splice)
{
    const char *configs[] = {"{\"data\":\"line-mark\"}",
                             "{\"data\":\"line-mark\",\"mark\":\"00000000000000000000000000000000\"}"};
    for (unsigned scenario = 0; scenario < 3; ++scenario)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse(configs[scenario == 2 ? 1 : 0]);
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        if (scenario != 0)
            lineSetMark(f.line, &inherited_mark);
        expected_mark     = scenario == 2 ? &zero_mark : &inherited_mark;
        header_init_count = 0;
        f.next->fnInitU   = headerMarkNextInit;
        tunnelNextUpstreamInit(f.prev, f.line);
        if (scenario == 0)
        {
            easyRequire(header_init_count == 0 && ! lineIsAlive(f.line) && f.finishes == 1,
                        "unset line mark reached next Init or leaked the owned line");
        }
        else
        {
            easyRequire(header_init_count == 1, "mark header missed next Init");
            uint8_t expected[kLineMarkSize + 7];
            memoryCopy(expected, expected_mark->bytes, kLineMarkSize);
            memoryCopy(expected + kLineMarkSize, "prebody", 7);
            sbuf_t *buf = easyPayload(splice);
            easyExpect(&f, buf, expected, sizeof(expected), kLineMarkSize + 3);
            tunnelUpstreamPayload(f.node, f.line, buf);
            easyRequire(f.expected == NULL && tunnelIsTransparentForLine(f.node, f.line),
                        "mark header was not prepended exactly once");
            headerRequireCleared(&f, f.line);
        }
        easyTeardown(&f);
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

static void testInvalidHeaderMarkSettings(void)
{
    const char *configs[] = {"{\"data\":\"line-mark\",\"mark\":42}",
                             "{\"data\":\"line-mark\",\"mark\":\"001122\"}",
                             "{\"data\":\"line-mark\",\"mark\":\"0000000000000000000000000000000g\"}",
                             "{\"data\":\"line-mark\",\"mark\":\"00000000000000000000000000000000\\u0000ff\"}",
                             "{\"data\":443,\"mark\":\"00000000000000000000000000000000\"}"};
    for (size_t i = 0; i < ARRAY_SIZE(configs); ++i)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse(configs[i]);
        easyRequire(node.node_settings_json != NULL && node.createHandle(&node) == NULL,
                    "invalid mark setting passed HeaderClient construction");
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

static void testHeaderRefusesUdp(void)
{
    const char *settings[] = {"{\"data\":443}",
                              "{\"data\":\"src_context->port\"}",
                              "{\"data\":\"proxy-protocol-v1\",\"frontend-ipv4\":\"192.0.2.2\"}",
                              "{\"data\":\"proxy-protocol-v2\",\"frontend-ipv4\":\"192.0.2.2\"}",
                              "{\"data\":\"src_context->protocol\"}",
                              "{\"data\":\"line-mark\",\"mark\":\"00000000000000000000000000000000\"}"};
    for (size_t mode = 0; mode < ARRAY_SIZE(settings); ++mode)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse(settings[mode]);
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        addresscontextSetOnlyProtocol(lineGetSourceAddressContext(f.line), IP_PROTO_TCP);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_UDP);
        header_init_count = 0;
        f.next->fnInitU   = headerRequireTcpInit;
        tunnelNextUpstreamInit(f.prev, f.line);
        easyRequire(! lineIsAlive(f.line) && f.finishes == 1 && header_init_count == 0,
                    "HeaderClient accepted a UDP-only carrier");
        easyTeardown(&f);
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

static line_t  *second_line;
static unsigned second_writes;
static bool     fail_first, finish_during_first;

static void submitHeaderByte(line_t *line, char marker)
{
    sbuf_t *buf               = easyPayload(protocol_splice);
    sbufGetMutablePtr(buf)[0] = (uint8_t) marker;
    if (marker == 'B' && (fail_first || finish_during_first))
        easyWatch(buf);
    tunnelUpstreamPayload(protocol_fixture->node, line, buf);
}

static void nestedHeaderInput(tunnel_t *t, line_t *l)
{
    discard t;
    if (l == second_line)
    {
        submitHeaderByte(l, 'D');
        easyRequire(second_writes == 0, "another line reentered its HeaderClient Init");
        return;
    }

    submitHeaderByte(l, 'A');
    submitHeaderByte(l, 'B');
    easyRequire(protocol_fixture->upstream == 0 && lineCanStartWork(l, protocol_fixture->node),
                "header processing ran inside the original Init");
}

static input_result_t nestedHeaderReceive(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t         *buf       = inputTake(incoming);
    easy_fixture_t *f         = protocol_fixture;
    const bool      secondary = l == second_line;
    const unsigned  index     = secondary ? second_writes++ : f->upstream++;
    const bool      first     = index == 0;
    easyRequire(t == f->next && (secondary || l == f->line) && sbufIsSplice(buf) == protocol_splice &&
                    index < (secondary ? 1U : 3U),
                "nested header changed target or representation");
    const size_t length = first ? 9 : 7;
    easyRequire(sbufGetLength(buf) == length, "header repeated during nested handoff");
    uint8_t bytes[9], expected[] = {0x12, 0x34, 'A', 'r', 'e', 'b', 'o', 'd', 'y'};
    expected[2] = secondary ? 'D' : (uint8_t) ('A' + index);
    sbufReadRangeToMemory(buf, bytes, length);
    easyRequire(memoryCompare(bytes, expected + (first ? 0 : 2), length) == 0,
                "nested input lost the one-time header or the submission order");
    lineReuseBuffer(l, buf);
    easyRequire(tunnelIsTransparentForLine(f->node, l) == ! first,
                "HeaderClient handoff occurred outside the first submission boundary");
    if (first && ! secondary)
    {
        submitHeaderByte(l, 'C');
        easyRequire(f->upstream == 1, "C reentered the first output");
        if (finish_during_first)
            tunnelCloseFrom(t, l);
        else
            tunnelNextUpstreamInit(f->prev, second_line);
    }
    return kInputReady;
}

static void testNestedHeader(bool splice)
{
    for (unsigned scenario = 0; scenario < 3; ++scenario)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse("{\"data\":4660}");
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        protocol_fixture    = &f;
        protocol_splice     = splice;
        f.next->fnInitU     = nestedHeaderInput;
        f.next->fnPayloadU  = nestedHeaderReceive;
        fail_first          = scenario == 1;
        finish_during_first = scenario == 2;
        if (fail_first)
            node.required_padding_left = 1;
        if (scenario == 0)
        {
            second_line   = twfObservedLine(f.prev);
            second_writes = 0;
            addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(second_line), IP_PROTO_TCP);
        }
        tunnelNextUpstreamInit(f.prev, f.line);
        if (scenario == 0)
        {
            easyRequire(f.upstream == 3 && tunnelIsTransparentForLine(f.node, f.line) && second_writes == 1 &&
                            tunnelIsTransparentForLine(f.node, second_line),
                        "one line's initial writes affected the other line");
            tunnelCloseFrom(f.prev, f.line);
            easyRequire(f.finishes == 1 && lineIsAlive(second_line), "primary Finish affected its companion");
            twfReleaseObservedLine(f.line);
            f.line      = second_line;
            second_line = NULL;
            tunnelCloseFrom(f.prev, f.line);
            easyRequire(f.finishes == 2, "transparent client failed to forward owner Finish");
        }
        else
        {
            easyRequireDisposed();
            easyRequire(! lineIsAlive(f.line) && f.upstream == (unsigned) finish_during_first &&
                            f.line->aborting == fail_first && f.finishes == (fail_first ? 0U : 1U),
                        "terminal first write lost Finish or delivered stale input");
        }
        easyTeardown(&f);
        protocol_fixture = NULL;
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

static unsigned header_pieces;

static input_result_t largeHeaderReceive(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    sbuf_t *buf = inputTake(input);
    easyRequire(tunnelStreamBufferFits(buf) && ! sbufIsSplice(buf), "unbounded HeaderClient output");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    if (! header_pieces)
        easyRequire(sbufGetLength(buf) == kTunnelPayloadHandoffBytes && bytes[0] == IP_PROTO_TCP && bytes[1] == 'A' &&
                        bytes[kTunnelPayloadHandoffBytes - 1] == 'A',
                    "first piece lost protocol or body");
    else
        easyRequire(sbufGetLength(buf) == 1 && bytes[0] == 'B', "suffix lost data or repeated the header");
    ++header_pieces;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void testHeaderHeadroom(void)
{
    // A consumed byte provides physical space, but contributes no extra allowance.
    node_t descriptor             = nodeHeaderClientGet();
    descriptor.node_settings_json = cJSON_Parse("{\"data\":\"dest_context->protocol\"}");
    easy_fixture_t large;
    easySetup(&large, descriptor.createHandle(&descriptor));
    large.next->fnPayloadU = largeHeaderReceive;
    tunnelNextUpstreamInit(large.prev, large.line);
    sbuf_t *input = sbufCreateWithPadding(kTunnelPayloadHandoffBytes + 1, 64);
    sbufSetLength(input, kTunnelPayloadHandoffBytes + 1);
    sbufShiftRight(input, 1);
    memorySet(sbufGetMutablePtr(input), 'A', kTunnelPayloadHandoffBytes);
    sbufGetMutablePtr(input)[kTunnelPayloadHandoffBytes - 1] = 'B';
    easyWatch(input);
    tunnelNextUpstreamPayload(large.prev, large.line, input);
    easyRequireDisposed();
    easyRequire(header_pieces == 2 && tunnelIsTransparentForLine(large.node, large.line),
                "HeaderClient did not finish its first handoff");
    easyTeardown(&large);
    cJSON_Delete(descriptor.node_settings_json);
    memoryFree(descriptor.type);

    for (unsigned advertised = 0; advertised < 2; ++advertised)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse("{\"data\":\"line-mark\",\"mark\":\"00112233445566778899aabbccddeeff\"}");
        if (advertised)
            node.required_padding_left = kLineMarkSize - 1;
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        tunnelNextUpstreamInit(f.prev, f.line);
        sbuf_t *buf = advertised ? easyPayload(false) : sbufCreate(1);
        easyWatch(buf);
        tunnelNextUpstreamPayload(f.prev, f.line, buf);
        easyRequireDisposed();
        easyRequire(! lineIsAlive(f.line) && f.line->aborting && f.finishes == 0 && f.upstream == 0,
                    "invalid header geometry escaped local refusal");
        easyTeardown(&f);
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

void testHeaderSplice(bool splice)
{
    const char   *settings[] = {"{\"data\":4660}",
                                "{\"data\":\"src_context->port\"}",
                                "{\"data\":\"proxy-protocol-v1\",\"frontend-ipv4\":\"192.0.2.2\"}",
                                "{\"data\":\"proxy-protocol-v2\",\"frontend-ipv4\":\"192.0.2.2\"}"};
    const uint8_t v2[]       = {13, 10, 13,  10, 0, 13, 10,  81, 85, 73, 84,   10,   0x21, 0x11,
                                0,  12, 192, 0,  2, 1,  192, 0,  2,  2,  0x12, 0x34, 0,    80};
    const char    v1[]       = "PROXY TCP4 192.0.2.1 192.0.2.2 4660 80\r\n";
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        node_t node             = nodeHeaderClientGet();
        node.node_settings_json = cJSON_Parse(settings[mode]);
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        addresscontextSetIpAddress(lineGetSourceAddressContext(f.line), "192.0.2.1");
        lineGetSourceAddressContext(f.line)->port          = 4660;
        lineGetRoutingContext(f.line)->peer_source_port    = 4660;
        lineGetRoutingContext(f.line)->local_listener_port = 80;
        easyRequire(f.node->lstate_size == 0, "port and PROXY headers should use no line storage");
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportBoth);
        header_init_count = 0;
        f.next->fnInitU   = headerRequireTcpInit;
        tunnelNextUpstreamInit(f.prev, f.line);
        easyRequire(header_init_count == 1, "header mode did not initialize next");
        uint8_t  expected[160];
        uint32_t header = mode < 2 ? 2 : mode == 2 ? sizeof(v1) - 1 : sizeof(v2);
        if (mode < 2)
        {
            expected[0] = 0x12;
            expected[1] = 0x34;
        }
        else
            memcpy(expected, mode == 2 ? (const void *) v1 : (const void *) v2, header);
        memcpy(expected + header, "prebody", 7);
        sbuf_t *buf = easyPayload(splice);
        easyExpect(&f, buf, expected, header + 7, header + 3);
        tunnelUpstreamPayload(f.node, f.line, buf);
        easyRequire(f.expected == NULL && f.upstream == 1, "first header delivery");
        easyRequire(tunnelIsTransparentForLine(f.node, f.line), "HeaderClient stayed active after its header");
        const uint8_t *state = lineGetState(f.line, f.node);
        for (uint32_t i = 0; i < f.node->lstate_size; ++i)
            easyRequire(state[i] == 0, "HeaderClient retained state after handoff");
        buf = easyPayload(! splice && WW_HAVE_SPLICE);
        easyExpect(&f, buf, "prebody", 7, 3);
        tunnelUpstreamPayload(f.node, f.line, buf);
        easyRequire(f.expected == NULL && f.upstream == 2, "header repeated on later/mixed delivery");
        buf = easyPayload(splice);
        easyExpect(&f, buf, "prebody", 7, 3);
        tunnelDownstreamPayload(f.node, f.line, buf);
        easyRequire(f.expected == NULL && f.downstream == 1, "downstream passthrough");
        tunnelCloseFrom(f.next, f.line);
        easyRequire(! lineIsAlive(f.line) && f.finishes == 1, "transparent HeaderClient lost Finish");
        easyTeardown(&f);
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
    node_t node             = nodeHeaderClientGet();
    node.node_settings_json = cJSON_Parse(settings[2]);
    easy_fixture_t f;
    easySetup(&f, node.createHandle(&node));
    tunnelNextUpstreamInit(f.prev, f.line);
    sbuf_t *buf = easyPayload(splice);
    easyWatch(buf);
    addresscontextSetIpAddress(lineGetSourceAddressContext(f.line), "192.0.2.1");
    fail_header = true;
    tunnelUpstreamPayload(f.node, f.line, buf);
    fail_header = false;
    easyRequireDisposed();
    easyRequire(! lineIsAlive(f.line) && f.line->aborting && f.finishes == 0 && f.upstream == 0,
                "header failure cleanup");
    easyTeardown(&f);
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    testHeaderProtocol(splice);
    testHeaderMark(splice);
    testNestedHeader(splice);
    if (! splice)
    {
        testHeaderRefusesUdp();
        testHeaderHeadroom();
        testInvalidHeaderMarkSettings();
    }
}
