/*
 * Covers: Verifies Router sniffing config, line-mark and resolver-DNS metadata matching,
 * Host/:authority/SNI classification behavior, protocol bits,
 * HTTP upgrade attributes, cleartext HTTP/2 authority sniffing, and protected QUIC/HTTP3 Initial SNI
 * vectors when Router QUIC sniffing is compiled in. The QUIC vector generator is kept at
 * `tests/unittests/fixtures/router_quic_sni/gen_quic_sni_vectors.go`; generated binary vectors are
 * checked in under `tests/unittests/fixtures/router_quic_sni/vectors`.
 * Cases: testSniffingConfig, testQuicSniffingRejectsNonQuicPayload, testQuicVectorFixtures,
 * testQuicHttp3AliasRoutesVector, testQuicSniffingSkippedOnTcpVector, testQuicBadVectorFallsThrough,
 * testProtocolConfig, testProtocolDescriptorTable; the driver lists the remaining cases
 * CTest: waterwall.router_sniffing_unit
 * Organization: Configuration and protocol classification share one routing fixture and
 * detected-metadata oracle. QUIC vectors are immutable external inputs; splice representations have a
 * separate router_splice suite.
 */
#include "Router/structure.h"

#include "fixtures/single_worker.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "generic_sniffer.h"
#include "modules/attributes/attributes.h"
#include "modules/destination_port/destination_port.h"
#include "modules/password/password.h"
#include "modules/protocol/protocol.h"
#include "modules/resolver_dns/resolver_dns.h"
#include "modules/source_port/source_port.h"
#include "modules/username/username.h"

#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
#include "Router/http2_sniffing.h"
#include <nghttp2/nghttp2.h>
#endif

#ifdef ROUTER_ENABLE_QUIC_SNIFFING
#include "Router/quic_sniffing.h"
#endif

#ifndef ROUTER_QUIC_SNI_VECTOR_DIR
#define ROUTER_QUIC_SNI_VECTOR_DIR "fixtures/router_quic_sni/vectors"
#endif


static line_t *testLineCreate(void)
{
    line_t *line =
        memoryAllocateCacheAlignedZero(sizeof(*line) + tunnelGetCorrectAlignedLineStateSize(sizeof(router_lstate_t)));
    require(line != NULL, "failed to allocate test line");
    atomic_init(&line->refc, 1);
    memorySet(line->active_tunnels_mask, 0xFF, sizeof(line->active_tunnels_mask));
    line->alive = true;
    line->wid   = 0;
    return line;
}

static void testLineDestroy(line_t *line)
{
    addresscontextReset(&line->routing_context.src_ctx);
    addresscontextReset(&line->routing_context.dest_ctx);
    lineClearUsers(line);
    memoryFreeAligned(line);
}

static cJSON *parseJsonObject(const char *text)
{
    cJSON *json = cJSON_Parse(text);
    require(json != NULL, "failed to parse test JSON");
    require(cJSON_IsObject(json), "test JSON is not an object");
    return json;
}

static uint32_t makeClientHello(uint8_t *buf, const char *sni)
{
    uint8_t *cursor = buf;

    *cursor++           = 0x16;
    *cursor++           = 0x03;
    *cursor++           = 0x01;
    uint8_t *record_len = cursor;
    cursor += 2;

    *cursor++          = 0x01;
    uint8_t *hello_len = cursor;
    cursor += 3;

    uint8_t *body = cursor;
    *cursor++     = 0x03;
    *cursor++     = 0x03;
    memorySet(cursor, 0x11, 32);
    cursor += 32;

    *cursor++ = 0;

    PUT_BE16(cursor, 2);
    cursor += 2;
    PUT_BE16(cursor, 0x1301);
    cursor += 2;

    *cursor++ = 1;
    *cursor++ = 0;

    uint8_t *extensions_len = cursor;
    cursor += 2;

    if (sni != NULL)
    {
        const uint32_t sni_len = (uint32_t) stringLength(sni);
        PUT_BE16(cursor, 0x0000);
        cursor += 2;
        PUT_BE16(cursor, (uint16_t) (2U + 3U + sni_len));
        cursor += 2;
        PUT_BE16(cursor, (uint16_t) (3U + sni_len));
        cursor += 2;
        *cursor++ = 0;
        PUT_BE16(cursor, (uint16_t) sni_len);
        cursor += 2;
        memoryCopy(cursor, sni, sni_len);
        cursor += sni_len;
    }

    uint32_t ext_len  = (uint32_t) (cursor - extensions_len - 2);
    uint32_t body_len = (uint32_t) (cursor - body);

    PUT_BE16(extensions_len, (uint16_t) ext_len);
    PUT_BE24(hello_len, body_len);
    PUT_BE16(record_len, (uint16_t) (4U + body_len));

    return (uint32_t) (cursor - buf);
}

#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
static void appendHttp2Wire(uint8_t **wire, size_t *wire_len, size_t *wire_cap, const uint8_t *data, size_t data_len)
{
    if (*wire_len + data_len > *wire_cap)
    {
        size_t new_cap = *wire_cap == 0 ? 1024U : *wire_cap;
        while (*wire_len + data_len > new_cap)
        {
            new_cap *= 2U;
        }

        uint8_t *grown = realloc(*wire, new_cap);
        require(grown != NULL, "realloc failed while collecting HTTP/2 test request");
        *wire     = grown;
        *wire_cap = new_cap;
    }

    memoryCopy(*wire + *wire_len, data, data_len);
    *wire_len += data_len;
}

static uint32_t makeHttp2PriorKnowledgeRequests(uint8_t **out_wire, const char *first_domain, bool first_uses_host,
                                                const char *fallback_host, const char *second_authority,
                                                uint32_t *first_request_len)
{
    nghttp2_session_callbacks *callbacks = NULL;
    nghttp2_session           *client    = NULL;

    require(nghttp2_session_callbacks_new(&callbacks) == 0, "HTTP/2 client callbacks allocation failed");
    require(nghttp2_session_client_new(&client, callbacks, NULL) == 0, "HTTP/2 client session allocation failed");

    require(nghttp2_submit_settings(client, NGHTTP2_FLAG_NONE, NULL, 0) == 0, "HTTP/2 client settings submit failed");

    nghttp2_nv headers[] = {
        {(uint8_t *) ":method", (uint8_t *) "GET", 7, 3, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":scheme", (uint8_t *) "http", 7, 4, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":path", (uint8_t *) "/", 5, 1, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) (first_uses_host ? "host" : ":authority"),
         (uint8_t *) first_domain,
         first_uses_host ? 4U : 10U,
         stringLength(first_domain),
         NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) "host",
         (uint8_t *) fallback_host,
         4,
         fallback_host != NULL ? stringLength(fallback_host) : 0,
         NGHTTP2_NV_FLAG_NONE},
    };

    uint8_t *wire     = NULL;
    size_t   wire_len = 0;
    size_t   wire_cap = 0;

    for (unsigned int request = 0; request < 2U; ++request)
    {
        if (request == 1U)
        {
            if (second_authority == NULL)
                break;
            headers[3] = (nghttp2_nv) {(uint8_t *) ":authority",
                                       (uint8_t *) second_authority,
                                       10,
                                       stringLength(second_authority),
                                       NGHTTP2_NV_FLAG_NONE};
        }
        const size_t count     = request == 0 && fallback_host != NULL ? ARRAY_SIZE(headers) : ARRAY_SIZE(headers) - 1;
        int32_t      stream_id = nghttp2_submit_request(client, NULL, headers, count, NULL, NULL);
        require(stream_id > 0, "HTTP/2 request submit failed");

        while (true)
        {
            const uint8_t *data = NULL;
            nghttp2_ssize  len  = nghttp2_session_mem_send2(client, &data);
            require(len >= 0, "HTTP/2 client mem_send failed");
            if (len == 0)
            {
                break;
            }
            appendHttp2Wire(&wire, &wire_len, &wire_cap, data, (size_t) len);
        }
        if (request == 0U && first_request_len != NULL)
        {
            *first_request_len = (uint32_t) wire_len;
        }
    }

    require(wire_len > 24U, "HTTP/2 prior-knowledge request did not include frames");
    require(wire_len <= UINT32_MAX, "HTTP/2 prior-knowledge request is too large");

    nghttp2_session_del(client);
    nghttp2_session_callbacks_del(callbacks);

    *out_wire = wire;
    return (uint32_t) wire_len;
}

static uint32_t makeHttp2PriorKnowledgeRequest(uint8_t **out_wire, const char *authority)
{
    return makeHttp2PriorKnowledgeRequests(out_wire, authority, false, NULL, NULL, NULL);
}
#endif

static void expectMatch(const char *name, router_match_t got, enum router_classify_result_e result, tunnel_t *target)
{
    if (got.result == result && got.target == target)
    {
        return;
    }

    fprintf(stderr,
            "%s: got result=%d target=%p, expected result=%d target=%p\n",
            name,
            got.result,
            (void *) got.target,
            result,
            (void *) target);
    exit(1);
}

static bool sniffingConfigSucceedsEx(const char *json_text, uint8_t expected_modes,
                                     bool expected_sniff_even_if_domain_is_already_provided)
{
    router_tstate_t ts   = {0};
    cJSON          *json = parseJsonObject(json_text);
    bool            ok   = routerLoadSniffing(&ts, json);
    bool            pass = ok;
    pass                 = pass && ts.sniffing_modes == expected_modes;
    pass = pass && ts.sniff_even_if_domain_is_already_provided == expected_sniff_even_if_domain_is_already_provided;
    cJSON_Delete(json);
    return pass;
}

static bool sniffingConfigSucceeds(const char *json_text, uint8_t expected_modes)
{
    return sniffingConfigSucceedsEx(json_text, expected_modes, false);
}

static bool sniffingConfigFails(const char *json_text)
{
    router_tstate_t ts   = {0};
    cJSON          *json = parseJsonObject(json_text);
    bool            ok   = routerLoadSniffing(&ts, json);
    cJSON_Delete(json);
    return ! ok;
}

static router_rule_t parseRule(const char *json_text, tunnel_t *target)
{
    router_rule_t rule  = {.target_tunnel = target};
    cJSON        *json  = parseJsonObject(json_text);
    uint32_t      count = 0;
    require(routerRuleParseConditions(&rule, json, 0, &count) && count != 0, "Router rule parse failed");
    cJSON_Delete(json);
    return rule;
}

static bool attributesConfigFails(const char *json_text)
{
    router_rule_t rule = {0};
    cJSON        *json = parseJsonObject(json_text);
    bool          fail = routerAttributesParse(&rule, json, 0) == kRouterFieldError;
    routerAttributesDestroy(&rule);
    cJSON_Delete(json);
    return fail;
}

static bool protocolConfigFails(const char *json_text)
{
    router_rule_t rule = {0};
    cJSON        *json = parseJsonObject(json_text);
    bool          fail = routerProtocolParse(&rule, json, 0) == kRouterFieldError;
    routerProtocolDestroy(&rule);
    cJSON_Delete(json);
    return fail;
}

static bool sourcePortConfigFails(const char *json_text)
{
    router_rule_t rule = {0};
    cJSON        *json = parseJsonObject(json_text);
    bool          fail = routerSourcePortParse(&rule, json, 0) == kRouterFieldError;
    routerSourcePortDestroy(&rule);
    cJSON_Delete(json);
    return fail;
}

static bool destinationPortConfigFails(const char *json_text)
{
    router_rule_t rule = {0};
    cJSON        *json = parseJsonObject(json_text);
    bool          fail = routerDestinationPortParse(&rule, json, 0) == kRouterFieldError;
    routerDestinationPortDestroy(&rule);
    cJSON_Delete(json);
    return fail;
}

static router_match_t classifyOneRuleWithState(router_tstate_t *ts, router_rule_t *rule, line_t *line,
                                               router_lstate_t *line_state, const uint8_t *payload,
                                               uint32_t payload_len)
{
    ts->rules       = rule;
    ts->rules_count = 1;

    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = line,
        .line_state   = line_state,
        .payload      = payload,
        .payload_len  = payload_len,
    };
    return routerClassify(ts, &mctx);
}

static router_match_t classifyOneRule(router_tstate_t *ts, router_rule_t *rule, line_t *line, const uint8_t *payload,
                                      uint32_t payload_len)
{
    router_lstate_t line_state;
    routerLinestateInitialize(&line_state, lineGetDestinationAddressContext(line));
    return classifyOneRuleWithState(ts, rule, line, &line_state, payload, payload_len);
}

static router_match_t classifyNoRules(router_tstate_t *ts, line_t *line, const uint8_t *payload, uint32_t payload_len)
{
    ts->rules       = NULL;
    ts->rules_count = 0;

    router_lstate_t line_state;
    routerLinestateInitialize(&line_state, lineGetDestinationAddressContext(line));
    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = line,
        .line_state   = &line_state,
        .payload      = payload,
        .payload_len  = payload_len,
    };
    return routerClassify(ts, &mctx);
}

static void requireDomain(address_context_t *ctx, const char *domain)
{
    uint32_t len = (uint32_t) stringLength(domain);
    require(ctx->domain != NULL, "destination domain was not stored");
    require(ctx->domain_len == len, "destination domain length is wrong");
    require(memoryCompare(ctx->domain, domain, len) == 0, "destination domain content is wrong");
    require(ctx->domain[len] == '\0', "destination domain is not NUL terminated");
}

static void testSniffingConfig(void)
{
    require(sniffingConfigSucceeds("{}", 0), "missing sniffing did not disable sniffing");
    require(sniffingConfigSucceeds("{\"sniffing\":[]}", 0), "empty sniffing did not disable sniffing");
    require(sniffingConfigSucceeds("{\"sniffing\":[\"http1\",\"TLS\",\"http1\"]}", kRouterSniffHttp1 | kRouterSniffTls),
            "valid sniffing modes were not parsed case-insensitively");
#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
    require(sniffingConfigSucceeds("{\"sniffing\":[\"HTTP2\"]}", kRouterSniffHttp2),
            "HTTP/2 sniffing mode was not parsed when Router HTTP/2 sniffing is enabled");
    require(sniffingConfigSucceeds("{\"sniffing\":[\"http\"]}", kRouterSniffHttp1 | kRouterSniffHttp2),
            "http sniffing alias did not expand to HTTP/1 + HTTP/2");
#else
    require(sniffingConfigFails("{\"sniffing\":[\"http2\"]}"),
            "HTTP/2 sniffing mode was accepted when Router HTTP/2 sniffing is disabled");
    require(sniffingConfigFails("{\"sniffing\":[\"http\"]}"),
            "http sniffing alias was accepted when Router HTTP/2 sniffing is disabled");
#endif
#ifdef ROUTER_ENABLE_QUIC_SNIFFING
    require(sniffingConfigSucceeds("{\"sniffing\":[\"QUIC\"]}", kRouterSniffQuic),
            "QUIC sniffing mode was not parsed when Router QUIC sniffing is enabled");
    require(sniffingConfigSucceeds("{\"sniffing\":[\"http3\"]}", kRouterSniffQuic),
            "HTTP/3 sniffing alias was not parsed as QUIC when Router QUIC sniffing is enabled");
#else
    require(sniffingConfigFails("{\"sniffing\":[\"quic\"]}"),
            "QUIC sniffing mode was accepted when Router QUIC sniffing is disabled");
    require(sniffingConfigFails("{\"sniffing\":[\"http3\"]}"),
            "HTTP/3 sniffing alias was accepted when Router QUIC sniffing is disabled");
#endif
#if defined(ROUTER_ENABLE_HTTP2_SNIFFING) && defined(ROUTER_ENABLE_QUIC_SNIFFING)
    require(sniffingConfigSucceeds("{\"sniffing\":[\"http\",\"http3\"]}",
                                   kRouterSniffHttp1 | kRouterSniffHttp2 | kRouterSniffQuic),
            "http + http3 sniffing aliases did not include all expected HTTP versions");
#endif
    require(sniffingConfigSucceedsEx("{\"sniff-even-if-domain-is-already-provided\":true,\"sniffing\":[\"http1\"]}",
                                     kRouterSniffHttp1,
                                     true),
            "sniff-even-if-domain-is-already-provided=true was not parsed");

    require(sniffingConfigFails("{\"sniffing\":\"http1\"}"), "string sniffing value was accepted");
    require(sniffingConfigFails("{\"sniffing\":[1]}"), "non-string sniffing item was accepted");
    require(sniffingConfigFails("{\"sniffing\":[\"client-hello\"]}"), "removed TLS alias was accepted");
    require(sniffingConfigFails("{\"sniff-even-if-domain-is-already-provided\":\"true\"}"),
            "non-boolean sniff-even-if-domain-is-already-provided was accepted");
    require(attributesConfigFails("{\"attributes\":[]}"), "empty Router attributes array was accepted");
    require(attributesConfigFails("{\"attributes\":[\"typo\"]}"), "unknown Router attribute was accepted");
}

#ifdef ROUTER_ENABLE_QUIC_SNIFFING
static void testQuicSniffingRejectsNonQuicPayload(void)
{
    uint8_t  host[UINT8_MAX + 1U];
    uint32_t host_len = 0;

    const uint8_t http[] = "GET / HTTP/1.1\r\nHost: not-quic.example.test\r\n\r\n";
    require(routerQuicSniffClientHelloSni(
                http, (uint32_t) sizeof(http) - 1U, host, (uint32_t) sizeof(host), &host_len) == kGenericSnifferMissing,
            "QUIC sniffing treated HTTP payload as QUIC");
    require(host_len == 0, "QUIC sniffing filled host for non-QUIC payload");

    const uint8_t partial_quic_long_header[] = {0xc3, 0x00};
    require(routerQuicSniffClientHelloSni(partial_quic_long_header,
                                          (uint32_t) sizeof(partial_quic_long_header),
                                          host,
                                          (uint32_t) sizeof(host),
                                          &host_len) == kGenericSnifferMissing,
            "partial QUIC long-header payload asked Router to keep buffering");

    const uint8_t truncated_v1_initial[] = {
        0xc3,
        0x00,
        0x00,
        0x00,
        0x01,
        0x08,
        0x01,
        0x02,
        0x03,
        0x04,
        0x05,
        0x06,
        0x07,
        0x08,
        0x00,
        0x00,
        0x40,
        0x20,
    };
    require(
        routerQuicSniffClientHelloSni(
            truncated_v1_initial, (uint32_t) sizeof(truncated_v1_initial), host, (uint32_t) sizeof(host), &host_len) ==
            kGenericSnifferMissing,
        "truncated QUIC v1 Initial asked Router to keep buffering");

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.53", 443, IP_PROTO_UDP),
            "failed to set UDP destination IP for QUIC sniffing test");

    router_tstate_t ts = {.sniffing_modes = kRouterSniffQuic};
    expectMatch("truncated UDP QUIC sniff falls through",
                classifyNoRules(&ts, line, truncated_v1_initial, (uint32_t) sizeof(truncated_v1_initial)),
                kRouterClassifyDefault,
                NULL);

    addresscontextReset(&line->routing_context.dest_ctx);
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.53", 443, IP_PROTO_TCP),
            "failed to set TCP destination IP for QUIC sniffing test");
    expectMatch("QUIC sniff skipped on TCP",
                classifyNoRules(&ts, line, truncated_v1_initial, (uint32_t) sizeof(truncated_v1_initial)),
                kRouterClassifyDefault,
                NULL);

    testLineDestroy(line);
}

typedef struct quic_vector_buffer_s
{
    uint8_t *data;
    uint32_t len;
    uint32_t cap;
} quic_vector_buffer_t;

static const char *quicSniffResultName(generic_sniffer_result_t result)
{
    switch (result)
    {
    case kGenericSnifferFound:
        return "Found";
    case kGenericSnifferNeedMore:
        return "NeedMore";
    case kGenericSnifferMissing:
        return "Missing";
    default:
        return "Unknown";
    }
}

static void quicVectorFail(const char *name, const char *expect, generic_sniffer_result_t result, const uint8_t *domain,
                           const char *want_domain, const char *comment)
{
    fprintf(stderr,
            "QUIC vector %s failed: expect=%s got=%s domain='%s' want='%s' note=%s\n",
            name,
            expect,
            quicSniffResultName(result),
            domain != NULL ? (const char *) domain : "",
            want_domain,
            comment);
    exit(1);
}

static void quicVectorPath(char *out, size_t out_len, const char *file_name)
{
    int written = snprintf(out, out_len, "%s/%s", ROUTER_QUIC_SNI_VECTOR_DIR, file_name);
    require(written > 0 && (size_t) written < out_len, "QUIC vector path is too long");
}

static uint8_t *readQuicVectorFile(const char *file_name, uint32_t *out_len)
{
    char path[1024];
    quicVectorPath(path, sizeof(path), file_name);

    FILE *f = fopen(path, "rb");
    require(f != NULL, "failed to open QUIC vector fixture");
    require(fseek(f, 0, SEEK_END) == 0, "failed to seek QUIC vector fixture");
    long file_size = ftell(f);
    require(file_size >= 0, "failed to tell QUIC vector fixture size");
    require(file_size <= (long) UINT32_MAX, "QUIC vector fixture is too large");
    rewind(f);

    uint32_t len = (uint32_t) file_size;
    uint8_t *buf = memoryAllocate(len == 0 ? 1U : len);
    require(buf != NULL, "failed to allocate QUIC vector fixture buffer");
    if (len > 0)
    {
        require(fread(buf, 1, len, f) == len, "failed to read QUIC vector fixture");
    }
    fclose(f);

    *out_len = len;
    return buf;
}

static void quicVectorAppend(quic_vector_buffer_t *buffer, const uint8_t *data, uint32_t data_len)
{
    require(data_len <= UINT32_MAX - buffer->len, "QUIC vector accumulated payload is too large");
    uint32_t need = buffer->len + data_len;
    if (need > buffer->cap)
    {
        uint32_t new_cap = buffer->cap == 0 ? 4096U : buffer->cap;
        while (new_cap < need)
        {
            require(new_cap <= UINT32_MAX / 2U, "QUIC vector accumulated payload capacity overflowed");
            new_cap *= 2U;
        }
        uint8_t *grown = memoryReAllocate(buffer->data, new_cap);
        require(grown != NULL, "failed to grow QUIC vector accumulated payload");
        buffer->data = grown;
        buffer->cap  = new_cap;
    }

    if (data_len > 0)
    {
        memoryCopy(buffer->data + buffer->len, data, data_len);
        buffer->len = need;
    }
}

static void quicVectorTrimLine(char *line)
{
    uint32_t len = (uint32_t) stringLength(line);
    while (len > 0 && (line[len - 1U] == '\n' || line[len - 1U] == '\r'))
    {
        line[--len] = '\0';
    }
}

static bool quicVectorSplitManifestLine(char *line, char **fields, uint32_t fields_count)
{
    char *cursor = line;
    for (uint32_t i = 0; i < fields_count; ++i)
    {
        fields[i] = cursor;
        if (i == fields_count - 1U)
        {
            return true;
        }

        char *bar = stringChr(cursor, '|');
        if (bar == NULL)
        {
            return false;
        }
        *bar   = '\0';
        cursor = bar + 1;
    }

    return true;
}

static bool quicVectorNextFile(char **cursor, const char **file_name)
{
    if (*cursor == NULL || **cursor == '\0')
    {
        return false;
    }

    char *start = *cursor;
    char *comma = stringChr(start, ',');
    if (comma != NULL)
    {
        *comma  = '\0';
        *cursor = comma + 1;
    }
    else
    {
        *cursor = NULL;
    }

    *file_name = start;
    return true;
}

static bool quicVectorFinalResultMatches(const char *expect, generic_sniffer_result_t result, const uint8_t *domain,
                                         uint32_t domain_len, const char *want_domain)
{
    bool domain_empty = domain_len == 0 && domain[0] == '\0';
    if (stringCompare(expect, "OK") == 0)
    {
        uint32_t want_len = (uint32_t) stringLength(want_domain);
        return result == kGenericSnifferFound && domain_len == want_len &&
               memoryCompare(domain, want_domain, want_len) == 0 && domain[want_len] == '\0';
    }
    if (stringCompare(expect, "NO_SNI") == 0)
    {
        return result == kGenericSnifferMissing && domain_empty;
    }
    if (stringCompare(expect, "FAIL") == 0)
    {
        return result != kGenericSnifferFound && domain_empty;
    }
    if (stringCompare(expect, "NEED_MORE_OR_FAIL") == 0)
    {
        return (result == kGenericSnifferNeedMore || result == kGenericSnifferMissing) && domain_empty;
    }
    if (stringCompare(expect, "UNSUPPORTED_OR_FAIL") == 0)
    {
        return result != kGenericSnifferFound && domain_empty;
    }

    return false;
}

static void runQuicVectorCase(char *line)
{
    char *fields[5] = {0};
    require(quicVectorSplitManifestLine(line, fields, ARRAY_SIZE(fields)), "malformed QUIC vector manifest line");

    const char *name        = fields[0];
    const char *expect      = fields[1];
    const char *want_domain = fields[2];
    char       *files_csv   = fields[3];
    const char *comment     = fields[4];

    quic_vector_buffer_t     accumulated = {0};
    generic_sniffer_result_t result      = kGenericSnifferMissing;
    uint8_t                  domain[UINT8_MAX + 1U];
    uint32_t                 domain_len = 0;
    domain[0]                           = '\0';

    char       *cursor = files_csv;
    const char *file_name;
    while (quicVectorNextFile(&cursor, &file_name))
    {
        require(file_name[0] != '\0', "empty QUIC vector fixture file name");

        uint32_t file_len = 0;
        uint8_t *file     = readQuicVectorFile(file_name, &file_len);
        quicVectorAppend(&accumulated, file, file_len);
        memoryFree(file);

        result = routerQuicSniffClientHelloSni(
            accumulated.data, accumulated.len, domain, (uint32_t) sizeof(domain), &domain_len);

        bool has_more_files = cursor != NULL && cursor[0] != '\0';
        if (has_more_files && stringCompare(expect, "OK") == 0 && result != kGenericSnifferNeedMore)
        {
            quicVectorFail(name, "intermediate NeedMore", result, domain, want_domain, comment);
        }
    }

    if (! quicVectorFinalResultMatches(expect, result, domain, domain_len, want_domain))
    {
        quicVectorFail(name, expect, result, domain, want_domain, comment);
    }

    memoryFree(accumulated.data);
}

static void testQuicVectorFixtures(void)
{
    char manifest[1024];
    quicVectorPath(manifest, sizeof(manifest), "manifest.txt");

    FILE *f = fopen(manifest, "r");
    require(f != NULL, "failed to open QUIC vector manifest");

    char     line[4096];
    uint32_t total = 0;
    while (fgets(line, sizeof(line), f) != NULL)
    {
        quicVectorTrimLine(line);
        if (line[0] == '\0' || line[0] == '#')
        {
            continue;
        }

        ++total;
        runQuicVectorCase(line);
    }
    fclose(f);

    require(total > 0, "QUIC vector manifest did not contain any test cases");
}

static void testQuicHttp3AliasRoutesVector(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x26;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.26", 443, IP_PROTO_UDP),
            "failed to set UDP destination IP for HTTP/3 vector test");
    ip_addr_t original_ip = line->routing_context.dest_ctx.ip_address;

    router_rule_t   rule = parseRule("{\"destination-domain\":\"basic.example\"}", target);
    router_tstate_t ts   = {0};
    cJSON          *json = parseJsonObject("{\"sniffing\":[\"http3\"]}");
    require(routerLoadSniffing(&ts, json), "HTTP/3 sniffing alias config failed");
    cJSON_Delete(json);
    require(ts.sniffing_modes == kRouterSniffQuic, "HTTP/3 sniffing alias did not enable QUIC sniffing");

    uint32_t vector_len = 0;
    uint8_t *vector     = readQuicVectorFile("01_single_initial.bin", &vector_len);
    expectMatch("HTTP/3 alias routed QUIC SNI",
                classifyOneRule(&ts, &rule, line, vector, vector_len),
                kRouterClassifyTarget,
                target);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "basic.example");
    require(dest->type_ip == kCCTypeIp, "HTTP/3 sniffed domain changed destination type away from IP");
    require(ipAddrCmp(&dest->ip_address, &original_ip), "HTTP/3 sniffed domain changed destination IP");
    require(dest->port == 443, "HTTP/3 sniffed domain changed destination port");
    require(dest->proto_udp, "HTTP/3 sniffed domain cleared destination UDP protocol");
    require(dest->domain_resolved, "IP-backed HTTP/3 sniffed domain was not marked resolved");

    memoryFree(vector);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testQuicSniffingSkippedOnTcpVector(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x27;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.27", 443, IP_PROTO_TCP),
            "failed to set TCP destination IP for QUIC vector test");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"basic.example\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffQuic};

    uint32_t vector_len = 0;
    uint8_t *vector     = readQuicVectorFile("01_single_initial.bin", &vector_len);
    expectMatch("QUIC vector sniff skipped on TCP",
                classifyOneRule(&ts, &rule, line, vector, vector_len),
                kRouterClassifyDefault,
                NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "TCP QUIC vector sniffing stored a domain");

    memoryFree(vector);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testQuicBadVectorFallsThrough(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x28;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.28", 443, IP_PROTO_UDP),
            "failed to set UDP destination IP for bad QUIC vector test");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"basic.example\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffQuic};

    uint32_t vector_len = 0;
    uint8_t *vector     = readQuicVectorFile("14_bad_gcm_tag.bin", &vector_len);
    expectMatch("bad QUIC vector falls through",
                classifyOneRule(&ts, &rule, line, vector, vector_len),
                kRouterClassifyDefault,
                NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "bad QUIC vector stored a domain");

    memoryFree(vector);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}
#endif

static void testProtocolConfig(void)
{
    require(protocolConfigFails("{\"protocol\":\"http\"}"), "removed protocol value http was accepted");
    require(protocolConfigFails("{\"protocol\":\"quic\"}"), "unsupported protocol value was accepted");
    require(protocolConfigFails("{\"protocol\":[1]}"), "non-string protocol value was accepted");

    router_rule_t rule = parseRule("{\"protocol\":[\"HTTP1\",\"tls\",\"BitTorrent\"]}", (tunnel_t *) (uintptr_t) 0x71);
    uint32_t expected = kAddressContextProtocolHttp1 | kAddressContextProtocolTls | kAddressContextProtocolBittorrent;
    require(rule.protocol.wanted_flags == expected, "protocol parser did not build the expected flag mask");
    routerRuleDestroyConditions(&rule);
}

static void testProtocolDescriptorTable(void)
{
    uint32_t                            count       = 0;
    const router_protocol_descriptor_t *descriptors = routerProtocolDescriptors(&count);
    uint32_t                            mask        = 0;

    require(count == 3, "Router protocol descriptor count changed unexpectedly");
    for (uint32_t i = 0; i < count; ++i)
    {
        require(descriptors[i].name != NULL, "Router protocol descriptor has no name");
        require(descriptors[i].flag != 0, "Router protocol descriptor has no flag");
        require(descriptors[i].sniff != NULL, "Router protocol descriptor has no sniffer");
        require((mask & descriptors[i].flag) == 0, "Router protocol descriptor flags overlap");
        require(routerProtocolFindDescriptorByName(descriptors[i].name) == &descriptors[i],
                "Router protocol descriptor lookup returned the wrong descriptor");
        mask |= descriptors[i].flag;
    }

    uint32_t expected = kAddressContextProtocolHttp1 | kAddressContextProtocolTls | kAddressContextProtocolBittorrent;
    require(mask == expected, "Router protocol descriptor table does not cover every protocol flag");
    require(routerProtocolFindDescriptorByName("missing") == NULL, "unknown Router protocol descriptor was found");
}

static void testPortMatchers(void)
{
    require(sourcePortConfigFails("{\"source-port\":\"443\"}"), "string source-port was accepted");
    require(sourcePortConfigFails("{\"source-port\":[80,\"443\"]}"), "non-integer source-port array item was accepted");
    require(sourcePortConfigFails("{\"source-port\":[]}"), "empty source-port array was accepted");
    require(sourcePortConfigFails("{\"source-port\":70000}"), "out-of-range source-port was accepted");
    require(sourcePortConfigFails("{\"source-port-range\":443}"), "non-array source-port-range was accepted");
    require(sourcePortConfigFails("{\"source-port-range\":[1000]}"), "single-element source-port-range was accepted");
    require(sourcePortConfigFails("{\"source-port-range\":[2000,1000]}"), "descending source-port-range was accepted");
    require(destinationPortConfigFails("{\"destination-port\":\"443\"}"), "string destination-port was accepted");
    require(destinationPortConfigFails("{\"destination-port\":-1}"), "negative destination-port was accepted");
    require(destinationPortConfigFails("{\"destination-port-range\":[80,443,8443]}"),
            "three-element destination-port-range was accepted");
    require(destinationPortConfigFails("{\"destination-port-range\":[80,443.5]}"),
            "fractional destination-port-range element was accepted");

    tunnel_t *source_target = (tunnel_t *) (uintptr_t) 0x81;
    line_t   *line          = testLineCreate();

    router_rule_t source_rule =
        parseRule("{\"source-port\":[80,443],\"source-port-range\":[1000,1002]}", source_target);
    router_tstate_t ts = {0};

    addresscontextSetPort(&line->routing_context.src_ctx, 80);
    expectMatch("source exact port route",
                classifyOneRule(&ts, &source_rule, line, NULL, 0),
                kRouterClassifyTarget,
                source_target);

    addresscontextSetPort(&line->routing_context.src_ctx, 1002);
    expectMatch("source inclusive high port route",
                classifyOneRule(&ts, &source_rule, line, NULL, 0),
                kRouterClassifyTarget,
                source_target);

    addresscontextSetPort(&line->routing_context.src_ctx, 999);
    expectMatch(
        "source port nonmatch route", classifyOneRule(&ts, &source_rule, line, NULL, 0), kRouterClassifyDefault, NULL);

    routerRuleDestroyConditions(&source_rule);
    testLineDestroy(line);

    tunnel_t *destination_target = (tunnel_t *) (uintptr_t) 0x82;
    line                         = testLineCreate();

    router_rule_t destination_rule =
        parseRule("{\"destination-port\":[53,443],\"destination-port-range\":[8000,8002]}", destination_target);

    addresscontextSetPort(&line->routing_context.dest_ctx, 53);
    expectMatch("destination exact port route",
                classifyOneRule(&ts, &destination_rule, line, NULL, 0),
                kRouterClassifyTarget,
                destination_target);

    addresscontextSetPort(&line->routing_context.dest_ctx, 8001);
    expectMatch("destination range middle port route",
                classifyOneRule(&ts, &destination_rule, line, NULL, 0),
                kRouterClassifyTarget,
                destination_target);

    addresscontextSetPort(&line->routing_context.dest_ctx, 1500);
    expectMatch("destination exact list is not a range",
                classifyOneRule(&ts, &destination_rule, line, NULL, 0),
                kRouterClassifyDefault,
                NULL);

    routerRuleDestroyConditions(&destination_rule);
    testLineDestroy(line);
}

static uint32_t gRouterTargetInitCalls;
static uint32_t gRouterFallbackInitCalls;

static void recordRouterTargetInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++gRouterTargetInitCalls;
}

static void recordRouterFallbackInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++gRouterFallbackInitCalls;
}

/* Classifier-only cases use bare storage. Init cases exercise a real
 * creator, the Router slot and every eligible branch. */
static void finishBranch(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static line_t *createRouterLine(tunnel_t *router)
{
    tunnel_t *owner = tunnelCreate(NULL, 0, 0);
    require(owner != NULL, "could not allocate Router line owner");
    tunnelBind(owner, router);
    router->fnInitU                      = routerTunnelUpStreamInit;
    router->fnFinU                       = routerTunnelUpStreamFinish;
    router_tstate_t *ts                  = tunnelGetState(router);
    tunnel_t        *nodes[kMaxChainLen] = {owner, router};
    uint16_t         count               = 2;
    if (router->next != NULL)
        nodes[count++] = router->next;
    for (uint32_t i = 0; i < ts->rules_count; ++i)
    {
        tunnel_t *entry = ts->rules[i].target_tunnel;
        require(count < kMaxChainLen, "too many Router test branches");
        tunnelBindDown(router, entry);
        nodes[count++] = entry;
    }
    for (uint16_t i = 2; i < count; ++i)
        nodes[i]->fnFinU = finishBranch;
    twfChainCreate(nodes, count, false);
    return twfObservedLine(owner);
}

static void destroyRouterLine(tunnel_t *router, line_t *line)
{
    tunnelCloseFrom(router->prev, line, NULL);
    twfReleaseObservedLine(line);
    twfChainDestroy(router->chain);
    tunnelDestroy(router->prev);
}

static void testResolverDnsConfig(void)
{
    const char *valid[] = {"{\"resolver-dns\":true}", "{\"resolver-dns\":false}"};
    require(routerIsKnownConditionKey("resolver-dns"), "resolver-dns condition is unknown to Router");
    for (uint32_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i)
    {
        cJSON        *json  = parseJsonObject(valid[i]);
        router_rule_t rule  = {0};
        uint32_t      count = 0;
        require(routerRuleParseConditions(&rule, json, 0, &count), "resolver-dns boolean failed to parse");
        require(count == 1 && rule.resolver_dns.present, "resolver-dns did not count as a routing condition");
        require(rule.resolver_dns.wanted == (i == 0), "resolver-dns boolean parsed incorrectly");
        routerRuleDestroyConditions(&rule);
        require(! rule.resolver_dns.present, "resolver-dns condition survived destruction");
        cJSON_Delete(json);
    }

    const char *invalid[] = {"{\"resolver-dns\":null}",
                             "{\"resolver-dns\":\"true\"}",
                             "{\"resolver-dns\":1}",
                             "{\"resolver-dns\":[true]}",
                             "{\"resolver-dns\":{}}"};
    for (uint32_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
    {
        cJSON        *json = parseJsonObject(invalid[i]);
        router_rule_t rule = {0};
        require(routerResolverDnsParse(&rule, json, 0) == kRouterFieldError,
                "resolver-dns accepted a non-boolean value");
        routerResolverDnsDestroy(&rule);
        cJSON_Delete(json);
    }
}

static void testResolverDnsMetadataLifetime(void)
{
    address_context_t dns = {0}, copy = {0};
    require(addresscontextSetIpAddressPortProtocol(&dns, "203.0.113.53", 53, IP_PROTO_UDP),
            "failed to set DNS metadata endpoint");
    addresscontextSetResolverDns(&dns, true);
    addresscontextCopy(&copy, &dns);
    require(addresscontextIsResolverDns(&copy), "logical context copy lost resolver DNS origin");
    copy.detected_protocols = kAddressContextProtocolTls;
    addresscontextSetDestinationPinned(&copy, true);
    addresscontextClearDetectedProtocols(&copy);
    addresscontextSetOnlyProtocol(&copy, IP_PROTO_TCP);
    require(addresscontextIsResolverDns(&copy), "sniff or transport reset lost resolver DNS origin");
    require(copy.detected_protocols == 0 && addresscontextDestinationIsPinned(&copy),
            "sniff reset changed independent route-control metadata");
    const uint8_t observed[] = "dns.example.test";
    require(addresscontextSetObservedDomain(&copy, observed, sizeof(observed) - 1U),
            "failed to set observed DNS endpoint domain");
    require(addresscontextIsResolverDns(&copy), "observed domain erased resolver DNS origin");
    addresscontextClearOptionalFlags(&copy);
    require(! addresscontextIsResolverDns(&copy), "full metadata clear retained resolver DNS origin");
    addresscontextCopy(&copy, &dns);
    addresscontextSetIpPort(&copy, &dns.ip_address, 443);
    require(! addresscontextIsResolverDns(&copy), "outer endpoint replacement inherited resolver DNS origin");
    addresscontextCopy(&copy, &dns);
    addresscontextReset(&copy);
    require(! addresscontextIsResolverDns(&copy), "context reset retained resolver DNS origin");
    addresscontextSetResolverDns(&dns, false);
    require(! addresscontextIsResolverDns(&dns), "explicit resolver DNS clear failed");
    addresscontextReset(&dns);
}

static void testRouterInitMatchesResolverDns(void)
{
    const uint8_t protocols[] = {IP_PROTO_UDP, IP_PROTO_TCP};
    for (uint32_t protocol = 0; protocol < sizeof(protocols) / sizeof(protocols[0]); ++protocol)
    {
        for (unsigned flags = 0; flags < 4; ++flags)
        {
            const bool         marked = (flags & 1U) != 0;
            const bool         wanted = (flags & 2U) != 0;
            tunnel_t *router   = tunnelCreate(NULL, sizeof(router_tstate_t), sizeof(router_lstate_t));
            tunnel_t *target   = tunnelCreate(NULL, 0, 0);
            tunnel_t *fallback = tunnelCreate(NULL, 0, 0);
            require(router != NULL && target != NULL && fallback != NULL,
                    "failed to allocate resolver DNS Router test tunnels");
            target->fnInitU   = recordRouterTargetInit;
            fallback->fnInitU = recordRouterFallbackInit;

            router_tstate_t *ts = tunnelGetState(router);
            ts->rules       = memoryAllocateZero(2 * sizeof(*ts->rules));
            ts->rules_count = 2;
            cJSON   *json   = parseJsonObject(wanted ? "{\"resolver-dns\":true}" : "{\"resolver-dns\":false}");
            uint32_t count  = 0;
            require(routerRuleParseConditions(ts->rules, json, 0, &count), "resolver DNS Router rule failed to parse");
            cJSON_Delete(json);
            ts->rules[0].target_tunnel = target;
            json = parseJsonObject(wanted ? "{\"resolver-dns\":false}" : "{\"resolver-dns\":true}");
            require(routerRuleParseConditions(&ts->rules[1], json, 1, &count),
                    "opposite resolver DNS Router rule failed to parse");
            cJSON_Delete(json);
            ts->rules[1].target_tunnel = fallback;

            gRouterTargetInitCalls   = 0;
            gRouterFallbackInitCalls = 0;
            line_t            *line  = createRouterLine(router);
            address_context_t *dest  = lineGetDestinationAddressContext(line);
            require(addresscontextSetIpAddressPortProtocol(dest, "203.0.113.53", 53, protocols[protocol]),
                    "failed to set resolver DNS Router destination");
            addresscontextSetResolverDns(dest, marked);
            dest->detected_protocols = kAddressContextProtocolTls;

            tunnelNextUpStreamInit(router->prev, line);
            require(gRouterTargetInitCalls == (marked == wanted),
                    "resolver DNS route selected incorrectly during Init");
            require(gRouterFallbackInitCalls == (marked != wanted),
                    "resolver DNS fallback selected incorrectly during Init");
            require(addresscontextIsResolverDns(dest) == marked, "Router Init changed resolver DNS origin");
            require(dest->detected_protocols == 0, "Router Init did not clear detected protocols");
            require(! addresscontextIsResolverDns(lineGetSourceAddressContext(line)),
                    "DNS destination marker contaminated source metadata");

            destroyRouterLine(router, line);
            routerRuleTableDestroy(ts);
            tunnelDestroy(fallback);
            tunnelDestroy(target);
            tunnelDestroy(router);
        }
    }
}

static void testResolverDnsKeepsProtocolSniffing(void)
{
    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.53", 53, IP_PROTO_TCP),
            "failed to set combined resolver DNS matcher endpoint");
    addresscontextSetResolverDns(&line->routing_context.dest_ctx, true);
    router_rule_t rule  = {0};
    cJSON        *json  = parseJsonObject("{\"resolver-dns\":true,\"protocol\":\"tls\"}");
    uint32_t      count = 0;
    require(routerRuleParseConditions(&rule, json, 0, &count) && count == 2,
            "failed to parse combined resolver DNS and protocol conditions");
    cJSON_Delete(json);
    rule.target_tunnel        = (tunnel_t *) (uintptr_t) 0x94;
    router_tstate_t ts        = {.needed_protocols = rule.protocol.wanted_flags};
    const uint8_t   partial[] = {0x16};
    expectMatch("resolver DNS keeps partial protocol sniffing",
                classifyOneRule(&ts, &rule, line, partial, sizeof(partial)),
                kRouterClassifyNeedMore,
                NULL);
    uint8_t        hello[256];
    const uint32_t hello_len = makeClientHello(hello, "dns.example.test");
    expectMatch("resolver DNS and sniffed protocol match together",
                classifyOneRule(&ts, &rule, line, hello, hello_len),
                kRouterClassifyTarget,
                rule.target_tunnel);
    addresscontextSetResolverDns(&line->routing_context.dest_ctx, false);
    expectMatch("sniffed protocol alone cannot match resolver DNS",
                classifyOneRule(&ts, &rule, line, hello, hello_len),
                kRouterClassifyDefault,
                NULL);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testLineMarkCondition(void)
{
    require(routerIsKnownConditionKey("line-mark"), "line-mark missing from known Router condition keys");
    static const char *const invalid[] = {
        "{\"line-mark\":null}",
        "{\"line-mark\":17}",
        "{\"line-mark\":[\"0123456789abcdef0123456789abcdef\"]}",
        "{\"line-mark\":\"0123456789abcdef0123456789abcde\"}",
        "{\"line-mark\":\"0123456789abcdef0123456789abcdef0\"}",
        "{\"line-mark\":\"0123456789abcdef0123456789abcdeg\"}",
        "{\"line-mark\":\"0123456789abcdef0123456789abcdef\\u0000suffix\"}",
        "{\"line-mark\\u0000suffix\":\"0123456789abcdef0123456789abcdef\"}",
    };
    router_rule_t rule  = {0};
    uint32_t      count = 0;
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        cJSON *json = parseJsonObject(invalid[i]);
        require(! routerRuleParseConditions(&rule, json, 0, &count), "invalid line-mark condition accepted");
        routerRuleDestroyConditions(&rule);
        cJSON_Delete(json);
    }
    cJSON *json = parseJsonObject("{\"line-mark\":\"00000000000000000000000000000000\"}");
    require(routerRuleParseConditions(&rule, json, 0, &count) && count == 1, "all-zero line mark failed to parse");
    cJSON_Delete(json);

    router_tstate_t ts   = {0};
    line_t         *line = testLineCreate();
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    rule.target_tunnel = (tunnel_t *) (uintptr_t) 0x95;
    expectMatch(
        "unset mark differs from all-zero", classifyOneRule(&ts, &rule, line, NULL, 0), kRouterClassifyDefault, NULL);
    line_mark_t mark = {0};
    lineSetMark(line, &mark);
    expectMatch("present all-zero mark matches",
                classifyOneRule(&ts, &rule, line, NULL, 0),
                kRouterClassifyTarget,
                rule.target_tunnel);
    mark.bytes[kLineMarkSize - 1] = 1;
    lineSetMark(line, &mark);
    expectMatch("all 16 mark bytes matter", classifyOneRule(&ts, &rule, line, NULL, 0), kRouterClassifyDefault, NULL);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testRouterInitEvaluatesOrderedMetadataPrefix(void)
{
    const struct
    {
        const char *name;
        const char *rules;
        int         selected;
        bool        dns;
        bool        sniff_domain;
    } cases[] = {
        {"mark and carrier network select during Init",
         "[{\"network\":\"udp\",\"line-mark\":\"0123456789abcdef0123456789abcdef\"},"
         "{\"network\":\"tcp\",\"line-mark\":\"0123456789ABCDEF0123456789ABCDEF\"}]",
         1,
         false,
         false},
        {"different mark rules out a payload-dependent rule during Init",
         "[{\"line-mark\":\"0123456789abcdef0123456789abcdee\",\"protocol\":\"tls\"},{\"network\":\"tcp\"}]",
         1,
         false,
         false},
        {"matching mark keeps payload-dependent rule eligible",
         "[{\"line-mark\":\"0123456789abcdef0123456789abcdef\",\"protocol\":\"tls\"},{\"network\":\"tcp\"}]",
         -1,
         false,
         false},
        {"another listener port cannot delay a server-first route",
         "[{\"source-port\":443,\"protocol\":\"tls\"},{\"network\":\"tcp\"}]",
         1,
         false,
         false},
        {"a destination outside the range cannot delay a server-first route",
         "[{\"destination-port-range\":[80,443],\"protocol\":\"http1\"},{\"network\":\"tcp\"}]",
         1,
         false,
         false},
        {"an application line skips a DNS-only payload rule",
         "[{\"resolver-dns\":true,\"protocol\":\"tls\"},{\"network\":\"tcp\"}]",
         1,
         false,
         false},
        {"matching metadata keeps the earlier protocol rule eligible",
         "[{\"destination-port\":53,\"source-port-range\":[0,80],\"resolver-dns\":false,\"protocol\":\"tls\"},"
         "{\"network\":\"tcp\"}]",
         -1,
         false,
         false},
        {"DNS metadata precedes TLS", "[{\"resolver-dns\":true},{\"protocol\":\"tls\"}]", 0, true, false},
        {"unmatched metadata precedes DNS",
         "[{\"network\":\"udp\"},{\"resolver-dns\":true},{\"protocol\":\"tls\"}]",
         1,
         true,
         false},
        {"earlier TLS rule remains undecided", "[{\"protocol\":\"tls\"},{\"resolver-dns\":true}]", -1, true, false},
        {"unmatched metadata cannot skip TLS",
         "[{\"network\":\"udp\"},{\"protocol\":\"tls\"},{\"resolver-dns\":true}]",
         -1,
         true,
         false},
        {"earlier attribute rule remains undecided",
         "[{\"attributes\":[\"http_upgrade_present\"]},{\"resolver-dns\":true}]",
         -1,
         true,
         false},
        {"DNS rule with protocol still needs payload",
         "[{\"resolver-dns\":true,\"protocol\":\"tls\"}]",
         -1,
         true,
         false},
        {"unmarked application still needs TLS", "[{\"resolver-dns\":true},{\"protocol\":\"tls\"}]", -1, false, false},
        {"configured domain sniffing precedes metadata route",
         "[{\"resolver-dns\":true},{\"protocol\":\"tls\"}]",
         -1,
         true,
         true},
    };

    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ++ci)
    {
        testCaseSet(cases[ci].name);
        tunnel_t *router = tunnelCreate(NULL, sizeof(router_tstate_t), sizeof(router_lstate_t));
        require(router != NULL, "failed to create ordered Router fixture");
        router_tstate_t *ts    = tunnelGetState(router);
        cJSON           *rules = cJSON_Parse(cases[ci].rules);
        require(cJSON_IsArray(rules), "invalid ordered Router rule fixture");
        ts->rules_count    = (uint32_t) cJSON_GetArraySize(rules);
        ts->rules          = memoryAllocateZero(ts->rules_count * sizeof(*ts->rules));
        ts->sniffing_modes = cases[ci].sniff_domain ? kRouterSniffTls : 0;
        for (uint32_t ri = 0; ri < ts->rules_count; ++ri)
        {
            uint32_t       present = 0;
            router_rule_t *rule    = &ts->rules[ri];
            require(routerRuleParseConditions(rule, cJSON_GetArrayItem(rules, (int) ri), ri, &present),
                    "failed to parse ordered Router rule");
            rule->target_tunnel = tunnelCreate(NULL, 0, 0);
            require(rule->target_tunnel != NULL, "failed to create ordered Router branch");
            rule->target_tunnel->fnInitU = recordRouterTargetInit;
            ts->needed_protocols |= rule->protocol.wanted_flags;
            ts->needs_http_upgrade_attribute |= rule->attributes.present;
        }
        cJSON_Delete(rules);

        gRouterTargetInitCalls = 0;
        line_t *line           = createRouterLine(router);
        require(
            addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.53", 53, IP_PROTO_TCP),
            "failed to set ordered Router destination");
        addresscontextSetResolverDns(&line->routing_context.dest_ctx, cases[ci].dns);
        line_mark_t mark;
        require(lineMarkParseHex("0123456789abcdef0123456789abcdef", &mark), "invalid fixture line mark");
        lineSetMark(line, &mark);
        tunnelNextUpStreamInit(router->prev, line);
        require(lineGetMark(line) != NULL && memoryEqual(lineGetMark(line)->bytes, mark.bytes, kLineMarkSize),
                "Router consumed or altered the mark during Init");
        router_lstate_t *ls = lineGetState(line, router);
        require(gRouterTargetInitCalls == (cases[ci].selected >= 0),
                "ordered Router initialized a branch at the wrong phase");
        if (cases[ci].selected >= 0)
        {
            require(ls->selected == ts->rules[cases[ci].selected].target_tunnel,
                    "ordered metadata evaluation selected the wrong branch");
        }
        else
        {
            require(ls->selected == NULL, "ordered Router skipped an earlier payload dependency");
        }

        if (cases[ci].sniff_domain)
        {
            uint8_t            hello[256];
            const uint32_t     length = makeClientHello(hello, "selected.example.test");
            router_match_ctx_t mctx   = {
                  .router_state = ts, .line = line, .line_state = ls, .payload = hello, .payload_len = length};
            expectMatch("domain observation precedes route selection",
                        routerClassify(ts, &mctx),
                        kRouterClassifyTarget,
                        ts->rules[0].target_tunnel);
            requireDomain(&line->routing_context.dest_ctx, "selected.example.test");
        }

        destroyRouterLine(router, line);
        for (uint32_t ri = 0; ri < ts->rules_count; ++ri)
            tunnelDestroy(ts->rules[ri].target_tunnel);
        routerRuleTableDestroy(ts);
        tunnelDestroy(router);
    }
}

static void testRouterInitClearsDetectedProtocolsAndPreservesRouteControl(void)
{
    tunnel_t *router   = tunnelCreate(NULL, sizeof(router_tstate_t), sizeof(router_lstate_t));
    tunnel_t *fallback = tunnelCreate(NULL, 0, 0);
    require(router != NULL && fallback != NULL, "failed to allocate Router Init test tunnels");
    fallback->fnInitU = recordRouterFallbackInit;
    tunnelBind(router, fallback);

    router_tstate_t *ts = tunnelGetState(router);
    ts->sniffing_modes  = kRouterSniffHttp1;

    gRouterFallbackInitCalls = 0;
    line_t            *line  = createRouterLine(router);
    address_context_t *dest  = lineGetDestinationAddressContext(line);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    dest->detected_protocols = kAddressContextProtocolHttp1 | kAddressContextProtocolBittorrent;
    addresscontextSetDestinationPinned(dest, true);
    addresscontextSetResolverDns(dest, true);

    tunnelNextUpStreamInit(router->prev, line);

    router_lstate_t *ls = lineGetState(line, router);
    require(dest->detected_protocols == 0, "Router Init retained previous protocol observations");
    require(addresscontextDestinationIsPinned(dest), "Router Init erased the destination pin");
    require(addresscontextIsResolverDns(dest), "Router Init erased resolver DNS origin");
    require(ls->selected == NULL, "Router upstream init did not initialize line state");
    require(ls->input.pending == NULL, "Router upstream init left pending payload state");
    require(gRouterFallbackInitCalls == 0, "payload-dependent Router rule selection initialized a branch too early");

    destroyRouterLine(router, line);
    tunnelDestroy(fallback);
    tunnelDestroy(router);
}

static void testRouterInitCommitsStaticRoute(void)
{
    tunnel_t *router   = tunnelCreate(NULL, sizeof(router_tstate_t), sizeof(router_lstate_t));
    tunnel_t *target   = tunnelCreate(NULL, 0, 0);
    tunnel_t *fallback = tunnelCreate(NULL, 0, 0);
    require(router != NULL && target != NULL && fallback != NULL,
            "failed to allocate static Router route test tunnels");
    target->fnInitU   = recordRouterTargetInit;
    fallback->fnInitU = recordRouterFallbackInit;
    tunnelBind(router, fallback);

    router_tstate_t *ts = tunnelGetState(router);
    ts->rules           = memoryAllocateZero(sizeof(*ts->rules));
    require(ts->rules != NULL, "failed to allocate static Router rule");
    ts->rules_count = 1;
    ts->rules[0]    = parseRule("{\"network\":\"tcp\"}", target);

    gRouterTargetInitCalls   = 0;
    gRouterFallbackInitCalls = 0;
    line_t *line             = createRouterLine(router);
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "198.51.100.10", 443, IP_PROTO_TCP),
            "failed to set static Router destination");

    tunnelNextUpStreamInit(router->prev, line);

    router_lstate_t *ls = lineGetState(line, router);
    require(gRouterTargetInitCalls == 1, "static Router target was not initialized during Init");
    require(gRouterFallbackInitCalls == 0, "static Router target fell through to the default branch");
    require(ls->selected == target, "static Router route was not committed before the first payload");

    destroyRouterLine(router, line);
    routerRuleTableDestroy(ts);
    tunnelDestroy(fallback);
    tunnelDestroy(target);
    tunnelDestroy(router);
}

static void testHttpSniffingMatchesDestinationDomain(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x10;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.10", 443, IP_PROTO_TCP),
            "failed to set destination IP");
    ip_addr_t original_ip = line->routing_context.dest_ctx.ip_address;

    router_rule_t   rule = parseRule("{\"destination-domain\":\"api.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffHttp1};

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: Api.Example.Test.:443\r\n\r\n";
    expectMatch("http sniffed domain route",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "Api.Example.Test");
    require(dest->type_ip == kCCTypeIp, "sniffed domain changed destination type away from IP");
    require(ipAddrCmp(&dest->ip_address, &original_ip), "sniffed domain changed destination IP");
    require(dest->port == 443, "sniffed domain changed destination port");
    require(dest->proto_tcp, "sniffed domain cleared destination protocol");
    require(dest->domain_resolved, "IP-backed sniffed domain was not marked resolved");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testTlsSniffingMatchesDestinationDomain(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x20;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "198.51.100.20", 443, IP_PROTO_TCP),
            "failed to set destination IP");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"*.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffTls};

    uint8_t  hello[256];
    uint32_t hello_len = makeClientHello(hello, "www.example.test");
    expectMatch(
        "tls sniffed domain route", classifyOneRule(&ts, &rule, line, hello, hello_len), kRouterClassifyTarget, target);

    requireDomain(&line->routing_context.dest_ctx, "www.example.test");
    require(line->routing_context.dest_ctx.domain_resolved, "IP-backed TLS sniffed domain was not marked resolved");
    require(line->routing_context.dest_ctx.detected_protocols == 0, "SNI-only sniff set an unrequested TLS bit");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testTlsProtocolWithoutUsableSni(void)
{
    tunnel_t       *target = (tunnel_t *) (uintptr_t) 0x20;
    router_rule_t   rule   = parseRule("{\"protocol\":\"tls\"}", target);
    router_tstate_t ts     = {.sniffing_modes = kRouterSniffTls, .needed_protocols = kAddressContextProtocolTls};

    // Both an absent extension and a name that normalizes to empty still identify TLS.
    const char *names[] = {NULL, "."};
    for (size_t i = 0; i < ARRAY_SIZE(names); ++i)
    {
        uint8_t        hello[256];
        const uint32_t len  = makeClientHello(hello, names[i]);
        line_t        *line = testLineCreate();
        expectMatch("TLS protocol without a usable SNI",
                    classifyOneRule(&ts, &rule, line, hello, len),
                    kRouterClassifyTarget,
                    target);
        require(line->routing_context.dest_ctx.domain == NULL, "empty TLS name became a destination domain");
        testLineDestroy(line);

        uint8_t        scratch[kGenericSnifferMaxWindowBytes];
        const uint8_t *host     = NULL;
        uint32_t       host_len = 0;
        require(genericsnifferSniffTlsClientHelloSni(hello, len, scratch, &host, &host_len) == kGenericSnifferMissing,
                "SNI-only probe matched a ClientHello without a usable name");
    }

    line_t *line = testLineCreate();
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "supplied.example.test");
    uint8_t        hello[256];
    const uint32_t len = makeClientHello(hello, "other.example.test");
    expectMatch("known domain keeps TLS protocol detection",
                classifyOneRule(&ts, &rule, line, hello, len),
                kRouterClassifyTarget,
                target);
    requireDomain(&line->routing_context.dest_ctx, "supplied.example.test");
    testLineDestroy(line);
    routerRuleDestroyConditions(&rule);
}

static void testTlsSniffingAcrossRecords(void)
{
    tunnel_t      *target = (tunnel_t *) (uintptr_t) 0x20;
    uint8_t        hello[256];
    uint32_t       hello_len = makeClientHello(hello, "fragment.example.test");
    uint32_t       body_len  = hello_len - 5U;
    const uint32_t splits[]  = {1U, 3U, body_len - 10U};

    for (size_t i = 0; i < ARRAY_SIZE(splits); ++i)
    {
        uint32_t split = splits[i];
        uint8_t  fragmented[sizeof(hello) + 5U];
        memoryCopy(fragmented, hello, 5U + split);
        PUT_BE16(fragmented + 3U, split);
        memoryCopy(fragmented + 5U + split, hello, 3U);
        PUT_BE16(fragmented + 8U + split, body_len - split);
        memoryCopy(fragmented + 10U + split, hello + 5U + split, body_len - split);
        uint32_t fragmented_len = hello_len + 5U;

        uint8_t        scratch[kGenericSnifferMaxWindowBytes];
        const uint8_t *host     = NULL;
        uint32_t       host_len = 0;
        require(genericsnifferSniffTlsClientHelloSni(fragmented, fragmented_len, scratch, &host, &host_len) ==
                        kGenericSnifferFound &&
                    host_len == stringLength("fragment.example.test") &&
                    memoryCompare(host, "fragment.example.test", host_len) == 0,
                "fragmented TLS SNI view did not survive return from the sniffer");

        line_t *line = testLineCreate();
        require(
            addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "198.51.100.20", 443, IP_PROTO_TCP),
            "failed to set fragmented TLS destination IP");
        router_rule_t rule =
            parseRule("{\"destination-domain\":\"fragment.example.test\",\"protocol\":\"tls\"}", target);
        router_tstate_t ts = {.sniffing_modes = kRouterSniffTls, .needed_protocols = kAddressContextProtocolTls};

        for (uint32_t available = 0; available < fragmented_len; ++available)
        {
            expectMatch("incomplete fragmented TLS route",
                        classifyOneRule(&ts, &rule, line, fragmented, available),
                        kRouterClassifyNeedMore,
                        NULL);
            require(line->routing_context.dest_ctx.domain == NULL,
                    "incomplete fragmented TLS stored a destination domain");
        }
        expectMatch("complete fragmented TLS route",
                    classifyOneRule(&ts, &rule, line, fragmented, fragmented_len),
                    kRouterClassifyTarget,
                    target);
        requireDomain(&line->routing_context.dest_ctx, "fragment.example.test");
        require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolTls) != 0,
                "fragmented TLS protocol was not detected");
        routerRuleDestroyConditions(&rule);
        testLineDestroy(line);

        // A complete coalesced delivery must make the same routing decision.
        line = testLineCreate();
        rule = parseRule("{\"destination-domain\":\"fragment.example.test\"}", target);
        expectMatch("coalesced fragmented TLS route",
                    classifyOneRule(&ts, &rule, line, fragmented, fragmented_len),
                    kRouterClassifyTarget,
                    target);
        requireDomain(&line->routing_context.dest_ctx, "fragment.example.test");
        routerRuleDestroyConditions(&rule);
        testLineDestroy(line);

        // An interposed record of another content type cannot continue a ClientHello.
        fragmented[5U + split] = 0x17U;
        require(genericsnifferSniffTlsClientHello(fragmented, fragmented_len) == kGenericSnifferMissing,
                "non-handshake continuation was detected as a TLS ClientHello");
        fragmented[5U + split] = 0x16U;
        PUT_BE16(fragmented + 8U + split, 0U);
        require(genericsnifferSniffTlsClientHello(fragmented, fragmented_len) == kGenericSnifferMissing,
                "empty handshake continuation was detected as a TLS ClientHello");
    }

    uint8_t incomplete[kGenericSnifferMaxWindowBytes] = {
        0x16, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03, 0x03, 0x3f, 0xff};
    require(genericsnifferSniffTlsClientHello(incomplete, sizeof(incomplete) - 1U) == kGenericSnifferNeedMore,
            "fragmented TLS cutoff rejected input below the sniff window");
    require(genericsnifferSniffTlsClientHello(incomplete, sizeof(incomplete)) == kGenericSnifferMissing,
            "fragmented TLS exceeded the incomplete-input sniff window");

    const uint8_t oversized[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0xff, 0xff, 0xff};
    require(genericsnifferSniffTlsClientHello(oversized, sizeof(oversized)) == kGenericSnifferMissing,
            "fragmented TLS accepted a handshake larger than its reassembly storage");
}

#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
static void testHttp2FirstRequestDomain(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x22;

    for (unsigned int first_uses_host = 0; first_uses_host < 2U; ++first_uses_host)
    {
        uint8_t *wire              = NULL;
        uint32_t first_request_len = 0;
        uint32_t wire_len          = makeHttp2PriorKnowledgeRequests(
            &wire, "first.example.test", first_uses_host != 0, NULL, "second.example.test", &first_request_len);
        require(wire_len > first_request_len, "HTTP/2 fixture omitted the second request");
        const uint32_t lengths[] = {first_request_len, wire_len};
        for (size_t i = 0; i < ARRAY_SIZE(lengths); ++i)
        {
            line_t *line = testLineCreate();
            require(addresscontextSetIpAddressPortProtocol(
                        &line->routing_context.dest_ctx, "203.0.113.22", 80, IP_PROTO_TCP),
                    "failed to set HTTP/2 first-request destination IP");
            router_rule_t   rule = parseRule("{\"destination-domain\":\"first.example.test\"}", target);
            router_tstate_t ts = {.sniffing_modes = kRouterSniffHttp2};
            expectMatch("HTTP/2 first request domain",
                        classifyOneRule(&ts, &rule, line, wire, lengths[i]),
                        kRouterClassifyTarget,
                        target);
            requireDomain(&line->routing_context.dest_ctx, "first.example.test");
            routerRuleDestroyConditions(&rule);
            testLineDestroy(line);
        }
        free(wire);
    }
}

static void testHttp2AuthorityPrecedence(void)
{
    const char *const names[] = {"first.example.test", "."};
    for (size_t i = 0; i < ARRAY_SIZE(names); ++i)
    {
        uint8_t       *wire   = NULL;
        const uint32_t length = makeHttp2PriorKnowledgeRequests(&wire, names[i], false, "fallback.test", NULL, NULL);
        uint8_t        host[UINT8_MAX + 1U];
        uint32_t       host_len         = 0;
        generic_sniffer_result_t result = routerHttp2SniffDomain(wire, length, host, sizeof(host), &host_len);
        if (i == 0)
            require(result == kGenericSnifferFound && stringCompare((const char *) host, names[i]) == 0,
                    "HTTP/2 Host overrode the request authority");
        else
            require(result == kGenericSnifferMissing && host_len == 0 && host[0] == 0,
                    "HTTP/2 Host replaced a present but unusable authority");
        free(wire);
    }
}

static void testHttp2PartialPrefaceNeedsMore(void)
{
    uint8_t  host[UINT8_MAX + 1U];
    uint32_t host_len = 0;

    const uint8_t partial_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n";
    require(routerHttp2SniffDomain(
                partial_preface, (uint32_t) sizeof(partial_preface) - 1U, host, (uint32_t) sizeof(host), &host_len) ==
                kGenericSnifferNeedMore,
            "partial valid HTTP/2 preface did not ask for more bytes");
    require(host_len == 0 && host[0] == '\0', "partial HTTP/2 preface filled a host");
}

static void testHttp2MalformedPayloadFallsThrough(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x21;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.21", 443, IP_PROTO_TCP),
            "failed to set malformed HTTP/2 destination IP");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"h2.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffHttp2};

    const uint8_t payload[] = "NOT HTTP/2\r\n\r\n";
    expectMatch("malformed HTTP/2 sniff falls through",
                classifyOneRule(&ts, &rule, line, payload, (uint32_t) sizeof(payload) - 1U),
                kRouterClassifyDefault,
                NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "malformed HTTP/2 payload stored a domain");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttp2SniffingMatchesDestinationDomain(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x22;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.22", 443, IP_PROTO_TCP),
            "failed to set HTTP/2 destination IP");
    ip_addr_t original_ip = line->routing_context.dest_ctx.ip_address;

    router_rule_t   rule = parseRule("{\"destination-domain\":\"h2.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffHttp2};

    uint8_t *request     = NULL;
    uint32_t request_len = makeHttp2PriorKnowledgeRequest(&request, "H2.Example.Test.:443");
    expectMatch("HTTP/2 sniffed authority route",
                classifyOneRule(&ts, &rule, line, request, request_len),
                kRouterClassifyTarget,
                target);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "H2.Example.Test");
    require(dest->type_ip == kCCTypeIp, "HTTP/2 sniffed domain changed destination type away from IP");
    require(ipAddrCmp(&dest->ip_address, &original_ip), "HTTP/2 sniffed domain changed destination IP");
    require(dest->port == 443, "HTTP/2 sniffed domain changed destination port");
    require(dest->proto_tcp, "HTTP/2 sniffed domain cleared destination TCP protocol");
    require(dest->domain_resolved, "IP-backed HTTP/2 sniffed domain was not marked resolved");

    free(request);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttp2SniffingSkippedOnUdpLines(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x23;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.23", 443, IP_PROTO_UDP),
            "failed to set UDP destination IP for HTTP/2 sniffing test");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"udp-h2.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffHttp2};

    uint8_t *request     = NULL;
    uint32_t request_len = makeHttp2PriorKnowledgeRequest(&request, "udp-h2.example.test");
    expectMatch("HTTP/2 sniff skipped on UDP",
                classifyOneRule(&ts, &rule, line, request, request_len),
                kRouterClassifyDefault,
                NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "UDP HTTP/2 sniffing stored a domain");

    free(request);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttpAliasRoutesHttp1AndHttp2(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x24;

    router_tstate_t ts   = {0};
    cJSON          *json = parseJsonObject("{\"sniffing\":[\"http\"]}");
    require(routerLoadSniffing(&ts, json), "http sniffing alias config failed");
    cJSON_Delete(json);
    require(ts.sniffing_modes == (kRouterSniffHttp1 | kRouterSniffHttp2),
            "http sniffing alias included an unexpected sniffing mode");

    router_rule_t rule = parseRule("{\"destination-domain\":\"alias.example.test\"}", target);

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.24", 80, IP_PROTO_TCP),
            "failed to set HTTP alias HTTP/1 destination IP");
    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: alias.example.test\r\n\r\n";
    expectMatch("http alias routed HTTP/1 Host",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);
    requireDomain(&line->routing_context.dest_ctx, "alias.example.test");
    testLineDestroy(line);

    line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.25", 443, IP_PROTO_TCP),
            "failed to set HTTP alias HTTP/2 destination IP");
    uint8_t *h2_request     = NULL;
    uint32_t h2_request_len = makeHttp2PriorKnowledgeRequest(&h2_request, "alias.example.test");
    expectMatch("http alias routed HTTP/2 authority",
                classifyOneRule(&ts, &rule, line, h2_request, h2_request_len),
                kRouterClassifyTarget,
                target);
    requireDomain(&line->routing_context.dest_ctx, "alias.example.test");

    free(h2_request);
    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}
#endif

static void testProtocolHttp1MatchesOnlyHttp1(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x72;

    line_t         *line = testLineCreate();
    router_rule_t   rule = parseRule("{\"protocol\":\"http1\"}", target);
    router_tstate_t ts   = {.needed_protocols = rule.protocol.wanted_flags};

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: protocol.example.test\r\n\r\n";
    expectMatch("http1 protocol route",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);
    require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolHttp1) != 0,
            "HTTP/1 protocol bit was not set");

    testLineDestroy(line);
    line = testLineCreate();

    const uint8_t http2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    expectMatch("http1 does not match HTTP/2 preface",
                classifyOneRule(&ts, &rule, line, http2_preface, (uint32_t) sizeof(http2_preface) - 1U),
                kRouterClassifyDefault,
                NULL);
    require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolHttp1) == 0,
            "HTTP/2 preface set the HTTP/1 protocol bit");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttp1CombinedInspection(void)
{
    // Both headers are already present before the final CRLF. Only the method may settle early.
    const uint8_t      request[] = "PROPFIND / HTTP/1.1\r\nUpGrAdE: websocket\r\nHost: route.test.:80\r\n\r\n";
    line_t            *line      = testLineCreate();
    address_context_t *dest      = lineGetDestinationAddressContext(line);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    router_lstate_t ls;
    routerLinestateInitialize(&ls, dest);
    router_tstate_t ts = {
        .sniffing_modes               = kRouterSniffHttp1,
        .needed_protocols             = kAddressContextProtocolHttp1,
        .needs_http_upgrade_attribute = true,
    };
    router_match_ctx_t ctx = {.router_state = &ts, .line = line, .line_state = &ls, .payload = request};
    for (uint32_t n = 0; n < sizeof(request) - 1U; ++n)
    {
        ctx.payload_len                             = n;
        const router_sniff_result_t result          = routerSniffRun(&ts, &ctx);
        const bool                  method_complete = n >= sizeof("PROPFIND ") - 1U;
        require(result.pending_protocols == (method_complete ? 0U : kAddressContextProtocolHttp1) &&
                    dest->detected_protocols == (method_complete ? kAddressContextProtocolHttp1 : 0U),
                "HTTP method and header completion were conflated");
        require(result.pending_domain && result.pending_upgrade && dest->domain == NULL && ls.sniffed_attributes == 0,
                "HTTP facts escaped an incomplete header block");
    }

    ctx.payload_len                    = sizeof(request) - 1U;
    const router_sniff_result_t result = routerSniffRun(&ts, &ctx);
    require(! result.pending_domain && ! result.pending_upgrade && result.pending_protocols == 0 &&
                ls.sniffed_attributes == kRouterAttributeHttpUpgradePresent,
            "completed HTTP headers lost Upgrade");
    requireDomain(dest, "route.test");
    testLineDestroy(line);

    const unsigned          headers   = kGenericSnifferHttp1Host | kGenericSnifferHttp1Upgrade;
    const uint8_t           preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    generic_sniffer_http1_t http      = genericsnifferInspectHttp1(preface, 3, headers);
    require(http.method == kGenericSnifferMissing && http.host_result == kGenericSnifferNeedMore &&
                http.upgrade == kGenericSnifferNeedMore,
            "partial PRI confused the HTTP protocol and header probes");
    http = genericsnifferInspectHttp1(preface, sizeof(preface) - 1U, headers);
    require(http.method == kGenericSnifferMissing && http.host_result == kGenericSnifferMissing &&
                http.upgrade == kGenericSnifferMissing,
            "HTTP/2 preface yielded HTTP/1 facts");

    const uint8_t duplicate[] = "GET / HTTP/1.1\nHost: .\nHost: second.test\nUpgrade:\n\n";
    http                      = genericsnifferInspectHttp1(duplicate, sizeof(duplicate) - 1U, headers);
    require(http.host_result == kGenericSnifferMissing && http.host == NULL && http.host_len == 0 &&
                http.upgrade == kGenericSnifferFound,
            "an unusable first Host hid Upgrade or allowed a second Host");
}

static void testProtocolBittorrentMatches(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x73;

    line_t         *line = testLineCreate();
    router_rule_t   rule = parseRule("{\"protocol\":\"bittorrent\"}", target);
    router_tstate_t ts   = {.needed_protocols = rule.protocol.wanted_flags};

    const uint8_t payload[] = {
        19, 'B', 'i', 't', 'T', 'o', 'r', 'r', 'e', 'n', 't', ' ', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l', 0x00,
    };

    expectMatch("bittorrent protocol route",
                classifyOneRule(&ts, &rule, line, payload, (uint32_t) sizeof(payload)),
                kRouterClassifyTarget,
                target);
    require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolBittorrent) != 0,
            "BitTorrent protocol bit was not set");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testProtocolBittorrentNeedMore(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x74;

    line_t         *line = testLineCreate();
    router_rule_t   rule = parseRule("{\"protocol\":\"bittorrent\"}", target);
    router_tstate_t ts   = {.needed_protocols = rule.protocol.wanted_flags};

    const uint8_t partial[] = {19, 'B', 'i', 't'};
    expectMatch("partial bittorrent protocol route",
                classifyOneRule(&ts, &rule, line, partial, (uint32_t) sizeof(partial)),
                kRouterClassifyNeedMore,
                NULL);
    require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolBittorrent) == 0,
            "partial BitTorrent prefix set the protocol bit too early");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testProtocolNonMatchFallsThrough(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x75;

    line_t         *line = testLineCreate();
    router_rule_t   rule = parseRule("{\"protocol\":\"bittorrent\"}", target);
    router_tstate_t ts   = {.needed_protocols = rule.protocol.wanted_flags};

    const uint8_t payload[] = "GET / HTTP/1.1\r\nHost: other.example.test\r\n\r\n";
    expectMatch("non-bittorrent protocol route",
                classifyOneRule(&ts, &rule, line, payload, (uint32_t) sizeof(payload) - 1U),
                kRouterClassifyDefault,
                NULL);
    require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolBittorrent) == 0,
            "nonmatching payload set the BitTorrent protocol bit");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testProtocolOrMatchesTls(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x76;

    line_t         *line = testLineCreate();
    router_rule_t   rule = parseRule("{\"protocol\":[\"bittorrent\",\"tls\"]}", target);
    router_tstate_t ts   = {.needed_protocols = rule.protocol.wanted_flags};

    uint8_t  hello[256];
    uint32_t hello_len = makeClientHello(hello, "protocol.example.test");
    expectMatch(
        "protocol OR TLS route", classifyOneRule(&ts, &rule, line, hello, hello_len), kRouterClassifyTarget, target);
    require((line->routing_context.dest_ctx.detected_protocols & kAddressContextProtocolTls) != 0,
            "TLS protocol bit was not set");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testNeedMoreAndWindowLimit(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x30;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.30", 80, IP_PROTO_TCP),
            "failed to set destination IP");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"api.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffHttp1 | kRouterSniffTls};

    const uint8_t partial_http[] = "GET / HTTP/1.1\r\nHo";
    expectMatch("partial http sniff",
                classifyOneRule(&ts, &rule, line, partial_http, (uint32_t) sizeof(partial_http) - 1U),
                kRouterClassifyNeedMore,
                NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "partial HTTP stored a domain");

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n";
    expectMatch("completed http sniff",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);

    addresscontextReset(&line->routing_context.dest_ctx);
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.30", 80, IP_PROTO_TCP),
            "failed to reset destination IP");

    uint8_t  hello[256];
    uint32_t hello_len = makeClientHello(hello, "api.example.test");
    expectMatch("partial tls sniff", classifyOneRule(&ts, &rule, line, hello, 3), kRouterClassifyNeedMore, NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "partial TLS stored a domain");

    expectMatch(
        "completed tls sniff", classifyOneRule(&ts, &rule, line, hello, hello_len), kRouterClassifyTarget, target);

    addresscontextReset(&line->routing_context.dest_ctx);
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.30", 80, IP_PROTO_TCP),
            "failed to reset destination IP after TLS");

    uint8_t too_large[kGenericSnifferMaxWindowBytes];
    memorySet(too_large, 'X', sizeof(too_large));
    too_large[0] = 'G';
    too_large[1] = 'E';
    too_large[2] = 'T';
    too_large[3] = ' ';

    expectMatch("http sniff window exhausted",
                classifyOneRule(&ts, &rule, line, too_large, (uint32_t) sizeof(too_large)),
                kRouterClassifyDefault,
                NULL);

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testSniffingDisabledDoesNotMatchIpOnlyDestination(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x40;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.40", 80, IP_PROTO_TCP),
            "failed to set destination IP");

    router_rule_t   rule = parseRule("{\"destination-domain\":\"api.example.test\"}", target);
    router_tstate_t ts   = {0};

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n";
    expectMatch("disabled sniffing",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);
    require(line->routing_context.dest_ctx.domain == NULL, "disabled sniffing stored a domain");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testDomainOnlyDestinationIsNotSniffedByDefault(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x50;

    line_t *line = testLineCreate();
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "old.example.test");
    addresscontextSetPort(&line->routing_context.dest_ctx, 443);

    router_rule_t   rule = parseRule("{\"destination-domain\":\"new.example.test\"}", target);
    router_tstate_t ts   = {.sniffing_modes = kRouterSniffHttp1};

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: new.example.test\r\n\r\n";
    expectMatch("domain-only destination skips sniffing by default",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "old.example.test");
    require(dest->type_ip == kCCTypeDomain, "domain-only destination changed type");
    require(! dest->domain_resolved, "domain-only destination was marked resolved without an IP");
    require(dest->port == 443, "domain-only destination changed port");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testDomainOnlyDestinationCanOptIntoSniffing(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x60;

    line_t *line = testLineCreate();
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "old.example.test");
    addresscontextSetPort(&line->routing_context.dest_ctx, 443);

    router_rule_t   rule = parseRule("{\"destination-domain\":\"new.example.test\"}", target);
    router_tstate_t ts   = {
          .sniffing_modes                           = kRouterSniffHttp1,
          .sniff_even_if_domain_is_already_provided = true,
    };

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: new.example.test\r\n\r\n";
    expectMatch("domain-only destination opt-in sniffing",
                classifyOneRule(&ts, &rule, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "new.example.test");
    require(dest->type_ip == kCCTypeDomain, "domain-only opt-in changed type");
    require(! dest->domain_resolved, "domain-only opt-in destination was marked resolved without an IP");
    require(dest->port == 443, "domain-only opt-in sniffed domain changed destination port");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testSniffingRunsWithoutRules(void)
{
    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.70", 443, IP_PROTO_TCP),
            "failed to set no-rules destination IP");

    router_tstate_t ts = {.sniffing_modes = kRouterSniffHttp1};

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: no-rules.example.test\r\n\r\n";
    expectMatch("no-rules sniffed IP-backed destination",
                classifyNoRules(&ts, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "no-rules.example.test");
    require(dest->type_ip == kCCTypeIp, "no-rules sniffing changed IP-backed destination type");
    require(dest->port == 443, "no-rules sniffing changed destination port");
    require(dest->domain_resolved, "no-rules IP-backed sniffing did not mark domain resolved");

    testLineDestroy(line);
}

static void testNoRulesSniffingRespectsExistingDomainSetting(void)
{
    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: new.example.test\r\n\r\n";

    line_t *line = testLineCreate();
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "old.example.test");
    addresscontextSetPort(&line->routing_context.dest_ctx, 443);

    router_tstate_t guarded = {.sniffing_modes = kRouterSniffHttp1};
    expectMatch("no-rules existing domain skips sniffing by default",
                classifyNoRules(&guarded, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);
    requireDomain(&line->routing_context.dest_ctx, "old.example.test");

    addresscontextReset(&line->routing_context.dest_ctx);
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "old.example.test");
    addresscontextSetPort(&line->routing_context.dest_ctx, 443);

    router_tstate_t opt_in = {
        .sniffing_modes                           = kRouterSniffHttp1,
        .sniff_even_if_domain_is_already_provided = true,
    };
    expectMatch("no-rules existing domain opt-in sniffing",
                classifyNoRules(&opt_in, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "new.example.test");
    require(dest->type_ip == kCCTypeDomain, "no-rules opt-in changed domain-backed destination type");
    require(! dest->domain_resolved, "no-rules opt-in marked domain-backed destination resolved");
    require(dest->port == 443, "no-rules opt-in changed destination port");

    testLineDestroy(line);
}

static void testWildcardIpDestinationIsNotMarkedResolved(void)
{
    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "0.0.0.0", 443, IP_PROTO_TCP),
            "failed to set wildcard destination IP");

    router_tstate_t ts = {.sniffing_modes = kRouterSniffHttp1};

    const uint8_t request[] = "GET / HTTP/1.1\r\nHost: wildcard.example.test\r\n\r\n";
    expectMatch("wildcard IP destination sniffing",
                classifyNoRules(&ts, line, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);

    address_context_t *dest = &line->routing_context.dest_ctx;
    requireDomain(dest, "wildcard.example.test");
    require(dest->type_ip == kCCTypeIp, "wildcard IP sniffing changed destination type");
    require(addresscontextIsAnyIp(dest), "wildcard IP sniffing changed destination IP");
    require(! dest->domain_resolved, "wildcard IP destination was marked resolved");

    testLineDestroy(line);
}

static void testHttpUpgradeAttributeMatches(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x90;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.90", 80, IP_PROTO_TCP),
            "failed to set upgrade destination IP");

    router_rule_t   rule = parseRule("{\"attributes\":[\"http_upgrade_present\"]}", target);
    router_tstate_t ts   = {
          .sniffing_modes               = kRouterSniffHttp1,
          .needs_http_upgrade_attribute = true,
    };
    router_lstate_t line_state;
    routerLinestateInitialize(&line_state, lineGetDestinationAddressContext(line));

    const uint8_t request[] = "GET /chat HTTP/1.1\r\n"
                              "Host: upgrade.example.test\r\n"
                              "Connection: keep-alive, Upgrade\r\n"
                              "Upgrade: websocket\r\n"
                              "\r\n";
    expectMatch("http upgrade attribute route",
                classifyOneRuleWithState(&ts, &rule, line, &line_state, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);
    require((line_state.sniffed_attributes & kRouterAttributeHttpUpgradePresent) != 0,
            "HTTP Upgrade header did not set the line-state attribute bit");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttpUpgradeAttributeMissingDoesNotMatch(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x91;

    line_t *line = testLineCreate();
    require(addresscontextSetIpAddressPortProtocol(&line->routing_context.dest_ctx, "203.0.113.91", 80, IP_PROTO_TCP),
            "failed to set no-upgrade destination IP");

    router_rule_t   rule = parseRule("{\"attributes\":[\"http_upgrade_present\"]}", target);
    router_tstate_t ts   = {
          .sniffing_modes               = kRouterSniffHttp1,
          .needs_http_upgrade_attribute = true,
    };
    router_lstate_t line_state;
    routerLinestateInitialize(&line_state, lineGetDestinationAddressContext(line));

    const uint8_t request[] = "GET /plain HTTP/1.1\r\n"
                              "Host: plain.example.test\r\n"
                              "Connection: keep-alive\r\n"
                              "\r\n";
    expectMatch("missing http upgrade attribute route",
                classifyOneRuleWithState(&ts, &rule, line, &line_state, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyDefault,
                NULL);
    require((line_state.sniffed_attributes & kRouterAttributeHttpUpgradePresent) == 0,
            "HTTP Upgrade attribute bit was set without an Upgrade header");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttpUpgradeAttributeSniffsWhenDestinationDomainExists(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x92;

    line_t *line = testLineCreate();
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "old.example.test");
    addresscontextSetPort(&line->routing_context.dest_ctx, 80);

    router_rule_t   rule = parseRule("{\"attributes\":[\"http_upgrade_present\"]}", target);
    router_tstate_t ts   = {
          .sniffing_modes               = kRouterSniffHttp1,
          .needs_http_upgrade_attribute = true,
    };
    router_lstate_t line_state;
    routerLinestateInitialize(&line_state, lineGetDestinationAddressContext(line));

    const uint8_t request[] = "GET /socket HTTP/1.1\r\n"
                              "Host: new.example.test\r\n"
                              "Upgrade: websocket\r\n"
                              "\r\n";
    expectMatch("http upgrade attribute with existing domain",
                classifyOneRuleWithState(&ts, &rule, line, &line_state, request, (uint32_t) sizeof(request) - 1U),
                kRouterClassifyTarget,
                target);
    require((line_state.sniffed_attributes & kRouterAttributeHttpUpgradePresent) != 0,
            "HTTP Upgrade attribute bit was not set when destination domain already existed");
    requireDomain(&line->routing_context.dest_ctx, "old.example.test");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testHttpUpgradeAttributeNeedMore(void)
{
    tunnel_t *target = (tunnel_t *) (uintptr_t) 0x93;

    line_t *line = testLineCreate();
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, "old.example.test");
    addresscontextSetPort(&line->routing_context.dest_ctx, 80);

    router_rule_t   rule = parseRule("{\"attributes\":[\"http_upgrade_present\"]}", target);
    router_tstate_t ts   = {
          .sniffing_modes               = kRouterSniffHttp1,
          .needs_http_upgrade_attribute = true,
    };
    router_lstate_t line_state;
    routerLinestateInitialize(&line_state, lineGetDestinationAddressContext(line));

    const uint8_t partial[] = "GET /socket HTTP/1.1\r\nUpgrade";
    expectMatch("partial http upgrade attribute route",
                classifyOneRuleWithState(&ts, &rule, line, &line_state, partial, (uint32_t) sizeof(partial) - 1U),
                kRouterClassifyNeedMore,
                NULL);
    require((line_state.sniffed_attributes & kRouterAttributeHttpUpgradePresent) == 0,
            "partial HTTP Upgrade header set the attribute bit too early");

    routerRuleDestroyConditions(&rule);
    testLineDestroy(line);
}

static void testPendingHttpUpgradeOnlyDelaysEligibleRules(void)
{
    tunnel_t     *target  = (tunnel_t *) (uintptr_t) 0x94;
    router_rule_t rules[] = {
        parseRule("{\"network\":\"udp\",\"attributes\":[\"http_upgrade_present\"]}", NULL),
        parseRule("{\"protocol\":\"http1\"}", target),
        parseRule("{\"network\":\"tcp\",\"attributes\":[\"http_upgrade_present\"]}", NULL),
    };
    router_tstate_t ts = {
        .rules                        = rules,
        .rules_count                  = ARRAY_SIZE(rules),
        .sniffing_modes               = kRouterSniffHttp1,
        .needed_protocols             = kAddressContextProtocolHttp1,
        .needs_http_upgrade_attribute = true,
    };

    line_t            *line = testLineCreate();
    address_context_t *dest = lineGetDestinationAddressContext(line);
    addresscontextDomainSetByString(dest, "supplied.example.test");
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    router_lstate_t ls;
    routerLinestateInitialize(&ls, dest);
    const uint8_t      partial[] = "GET / HTTP/1.1\r\nUpgr";
    router_match_ctx_t mctx      = {
             .router_state = &ts,
             .line         = line,
             .line_state   = &ls,
             .payload      = partial,
             .payload_len  = sizeof(partial) - 1U,
    };

    expectMatch("unrelated Upgrade probes do not delay an HTTP protocol match",
                routerClassify(&ts, &mctx),
                kRouterClassifyTarget,
                target);
    require(dest->detected_protocols == kAddressContextProtocolHttp1, "partial HTTP request lost its protocol flag");

    ts.sniff_even_if_domain_is_already_provided = true;
    expectMatch("explicit domain inspection still needs the headers",
                routerClassify(&ts, &mctx),
                kRouterClassifyNeedMore,
                NULL);

    for (size_t i = 0; i < ARRAY_SIZE(rules); ++i)
        routerRuleDestroyConditions(&rules[i]);
    testLineDestroy(line);
}

static void testAuthenticatedIdentityMatchesCredentialMarkers(void)
{
    line_t            *line = testLineCreate();
    router_lstate_t    ls;
    routerLinestateInitialize(&ls, lineGetDestinationAddressContext(line));
    router_match_ctx_t mctx = {.line = line, .line_state = &ls};
    user_handle_t      vless_handle;

    router_rule_t username_rule = parseRule("{\"username\":\"vless-user\"}", NULL);
    router_rule_t password_rule = parseRule("{\"password\":\"trojan-password\"}", NULL);
    router_rule_t pair_rule     = parseRule("{\"username\":\"vless-user\",\"password\":\"vless-password\"}", NULL);
    router_rule_t crossed_rule  = parseRule("{\"username\":\"vless-user\",\"password\":\"trojan-password\"}", NULL);
    router_rule_t list_pair =
        parseRule("{\"username\":[\"absent\",\"trojan-user\"],\"password\":[\"absent\",\"trojan-password\"]}", NULL);
    router_rule_t list_crossed =
        parseRule("{\"username\":[\"absent\",\"trojan-user\"],\"password\":[\"absent\",\"vless-password\"]}", NULL);

    userHandleSet(&vless_handle, 7, 42);
    lineAddUser(line, &vless_handle, "vless-user", "vless-password");
    lineAddAuthenticatedCredentials(line, "trojan-user", "trojan-password");

    require(routerUsernameMatch(&username_rule, &mctx), "Router username did not match an older credential marker");
    require(routerPasswordMatch(&password_rule, &mctx), "Router password did not match the latest credential marker");
    require(routerUsernameMatch(&pair_rule, &mctx), "Router username/password pair did not match one marker");
    require(routerPasswordMatch(&pair_rule, &mctx), "Router password pair check did not match one marker");
    require(! routerUsernameMatch(&crossed_rule, &mctx), "Router username match crossed stacked credential markers");
    require(! routerPasswordMatch(&crossed_rule, &mctx), "Router password match crossed stacked credential markers");
    require(routerRuleMatches(&list_pair, &mctx), "Router ignored a matching pair after the first list entries");
    require(! routerRuleMatches(&list_crossed, &mctx), "Router accepted a pair from different credential markers");

    routerRuleDestroyConditions(&list_crossed);
    routerRuleDestroyConditions(&list_pair);
    routerRuleDestroyConditions(&crossed_rule);
    routerRuleDestroyConditions(&pair_rule);
    routerRuleDestroyConditions(&password_rule);
    routerRuleDestroyConditions(&username_rule);
    testLineDestroy(line);
}

int main(void)
{
    testCaseSet("router_sniffing_test");
    twfRuntimeSetup();
    testSniffingConfig();
#ifdef ROUTER_ENABLE_QUIC_SNIFFING
    testQuicSniffingRejectsNonQuicPayload();
    testQuicVectorFixtures();
    testQuicHttp3AliasRoutesVector();
    testQuicSniffingSkippedOnTcpVector();
    testQuicBadVectorFallsThrough();
#endif
    testProtocolConfig();
    testProtocolDescriptorTable();
    testPortMatchers();
    testResolverDnsConfig();
    testResolverDnsMetadataLifetime();
    testRouterInitMatchesResolverDns();
    testResolverDnsKeepsProtocolSniffing();
    testLineMarkCondition();
    testRouterInitEvaluatesOrderedMetadataPrefix();
    testRouterInitClearsDetectedProtocolsAndPreservesRouteControl();
    testRouterInitCommitsStaticRoute();
    testHttpSniffingMatchesDestinationDomain();
    testTlsSniffingMatchesDestinationDomain();
    testTlsProtocolWithoutUsableSni();
    testTlsSniffingAcrossRecords();
#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
    testHttp2FirstRequestDomain();
    testHttp2AuthorityPrecedence();
    testHttp2PartialPrefaceNeedsMore();
    testHttp2MalformedPayloadFallsThrough();
    testHttp2SniffingMatchesDestinationDomain();
    testHttp2SniffingSkippedOnUdpLines();
    testHttpAliasRoutesHttp1AndHttp2();
#endif
    testProtocolHttp1MatchesOnlyHttp1();
    testHttp1CombinedInspection();
    testProtocolBittorrentMatches();
    testProtocolBittorrentNeedMore();
    testProtocolNonMatchFallsThrough();
    testProtocolOrMatchesTls();
    testNeedMoreAndWindowLimit();
    testSniffingDisabledDoesNotMatchIpOnlyDestination();
    testDomainOnlyDestinationIsNotSniffedByDefault();
    testDomainOnlyDestinationCanOptIntoSniffing();
    testSniffingRunsWithoutRules();
    testNoRulesSniffingRespectsExistingDomainSetting();
    testWildcardIpDestinationIsNotMarkedResolved();
    testHttpUpgradeAttributeMatches();
    testHttpUpgradeAttributeMissingDoesNotMatch();
    testHttpUpgradeAttributeSniffsWhenDestinationDomainExists();
    testHttpUpgradeAttributeNeedMore();
    testPendingHttpUpgradeOnlyDelaysEligibleRules();
    testAuthenticatedIdentityMatchesCredentialMarkers();
    twfRuntimeTeardown();
    return 0;
}
