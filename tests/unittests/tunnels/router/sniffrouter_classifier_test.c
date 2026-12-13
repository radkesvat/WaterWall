/*
 * Covers SniffRouter domain and detector settings, route order, HTTP Host,
 * TLS SNI and reverse handshakes. Targets stand in for resolved branch entries.
 * CTest: waterwall.sniffrouter_classifier_unit
 */
#include "SniffRouter/structure.h"

static uint32_t make_client_hello(uint8_t *buf, const char *sni)
{
    uint8_t *cursor  = buf;
    uint32_t sni_len = sni != NULL ? (uint32_t) stringLength(sni) : 0;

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

    if (sni != NULL)
    {
        uint8_t *extensions_len = cursor;
        cursor += 2;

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

        uint32_t ext_len = (uint32_t) (cursor - extensions_len - 2);
        PUT_BE16(extensions_len, (uint16_t) ext_len);
    }

    uint32_t body_len = (uint32_t) (cursor - body);

    PUT_BE24(hello_len, body_len);
    PUT_BE16(record_len, (uint16_t) (4U + body_len));

    return (uint32_t) (cursor - buf);
}

static int expect_match(const char *name, sniffrouter_match_t got, enum sniffrouter_classify_result_e result,
                        tunnel_t *target)
{
    if (got.result == result && got.target == target)
    {
        return 0;
    }

    fprintf(stderr,
            "%s: got result=%d target=%p, expected result=%d target=%p\n",
            name,
            got.result,
            (void *) got.target,
            result,
            (void *) target);
    return 1;
}

static int testRouteSettings(void)
{
    static const struct
    {
        const char                        *json;
        bool                               valid;
        enum sniffrouter_classify_result_e result;
    } cases[] = {
        {"{\"domain\":\"*\"}", true, kSniffClassifyTarget},
        {"{\"domain\":\"*.\"}", false, kSniffClassifyDefault},
        {"{\"domain\":\"*..\"}", false, kSniffClassifyDefault},
        {"{\"domain\":\"*..test\"}", false, kSniffClassifyDefault},
        {"{\"domain\":\"*\\u0000.example.test\"}", false, kSniffClassifyDefault},
        {"{\"domains\":[\"example.test\",\"*...\"]}", false, kSniffClassifyDefault},
        {"{\"domain\":\"*.EXAMPLE.test.\"}", true, kSniffClassifyTarget},
        {"{\"domain\":\"*.api.example.test\"}", true, kSniffClassifyDefault},
        {"{\"domain\":\"*.xample.test\"}", true, kSniffClassifyDefault},
        {"{\"domains\":\"API.Example.test..\",\"detection\":\"HTtp1\"}", true, kSniffClassifyTarget},
        {"{\"domains\":[\"other.test\",\"*.test\"],\"detection\":[\"Tls\",\"Http1\"]}", true, kSniffClassifyTarget},
        {"{\"domain\":\"*\",\"detection\":\"TLS\"}", true, kSniffClassifyDefault},
        {"{\"domain\":\"*\",\"detection\":[\"tls\",\"http1\\u0000x\"]}", false, kSniffClassifyDefault},
        {"{\"domain\":[\"*\"]}", false, kSniffClassifyDefault},
        {"{\"domain\":\"*\",\"domains\":\"*\"}", false, kSniffClassifyDefault},
        {"{\"detection\":\"tls\"}", false, kSniffClassifyDefault},
        {"{\"detection\":\"reverse-handshake\"}", true, kSniffClassifyDefault},
        {"{\"detection\":\"http\",\"domain\":\"*\"}", false, kSniffClassifyDefault},
    };
    static const uint8_t request[] = "GET / HTTP/1.1\r\nHost: Api.EXAMPLE.test.:443\r\n\r\n";
    tunnel_t             target    = {0};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        sniffrouter_tstate_t ts = {.routes_count = 1, .routes = memoryAllocateZero(sizeof(sniffrouter_route_t))};
        ts.routes[0].tunnel     = &target;
        cJSON *json             = cJSON_Parse(cases[i].json);
        if (json == NULL)
        {
            fprintf(stderr, "invalid test JSON: %s\n", cases[i].json);
            sniffrouterRouteTableDestroy(&ts);
            return 1;
        }
        const bool valid = sniffrouterLoadRouteMatch(&ts, json, 0);
        cJSON_Delete(json);
        int failed = valid != cases[i].valid;
        if (failed)
            fprintf(stderr, "unexpected route acceptance for %s\n", cases[i].json);
        else if (valid)
            failed = expect_match(cases[i].json,
                                  sniffrouterClassify(&ts, request, sizeof(request) - 1),
                                  cases[i].result,
                                  cases[i].result == kSniffClassifyTarget ? &target : NULL);
        sniffrouterRouteTableDestroy(&ts);
        if (failed)
            return 1;
    }
    return 0;
}

static int testClassifications(sniffrouter_tstate_t ts)
{
    sniffrouter_route_t *routes       = ts.routes;
    tunnel_t            *http_target  = (tunnel_t *) (uintptr_t) 0x10;
    tunnel_t            *tls_target   = (tunnel_t *) (uintptr_t) 0x20;
    tunnel_t            *exact_target = (tunnel_t *) (uintptr_t) 0x28;

    routes[0].tunnel = http_target;
    routes[1].tunnel = tls_target;
    routes[2].tunnel = exact_target;

    const uint8_t http_request[] = "GET / HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n";
    if (expect_match("http route",
                     sniffrouterClassify(&ts, http_request, (uint32_t) sizeof(http_request) - 1U),
                     kSniffClassifyTarget,
                     http_target) != 0)
    {
        return 1;
    }

    uint8_t  wildcard_hello[256];
    uint32_t wildcard_hello_len = make_client_hello(wildcard_hello, "www.example.test");
    if (expect_match("partial tls route", sniffrouterClassify(&ts, wildcard_hello, 3), kSniffClassifyNeedMore, NULL) !=
        0)
    {
        return 1;
    }

    if (expect_match(
            "partial tls record body", sniffrouterClassify(&ts, wildcard_hello, 5), kSniffClassifyNeedMore, NULL) != 0)
    {
        return 1;
    }

    if (expect_match("tls wildcard route",
                     sniffrouterClassify(&ts, wildcard_hello, wildcard_hello_len),
                     kSniffClassifyTarget,
                     tls_target) != 0)
    {
        return 1;
    }

    // Keep SNI bytes intact when a TLS record boundary falls inside the hostname.
    uint8_t  fragmented_hello[sizeof(wildcard_hello) + 5U];
    uint32_t split = wildcard_hello_len - 5U - 8U;
    memoryCopy(fragmented_hello, wildcard_hello, 5U + split);
    PUT_BE16(fragmented_hello + 3U, split);
    memoryCopy(fragmented_hello + 5U + split, wildcard_hello, 3U);
    PUT_BE16(fragmented_hello + 8U + split, wildcard_hello_len - 5U - split);
    memoryCopy(fragmented_hello + 10U + split, wildcard_hello + 5U + split, wildcard_hello_len - 5U - split);
    for (uint32_t available = 0; available < wildcard_hello_len + 5U; ++available)
    {
        if (expect_match("partial fragmented tls route",
                         sniffrouterClassify(&ts, fragmented_hello, available),
                         kSniffClassifyNeedMore,
                         NULL) != 0)
        {
            return 1;
        }
    }
    if (expect_match("fragmented tls wildcard route",
                     sniffrouterClassify(&ts, fragmented_hello, wildcard_hello_len + 5U),
                     kSniffClassifyTarget,
                     tls_target) != 0)
    {
        return 1;
    }

    uint8_t  wildcard_upper_hello[256];
    uint32_t wildcard_upper_len = make_client_hello(wildcard_upper_hello, "WWW.EXAMPLE.TEST");
    if (expect_match("tls wildcard case-insensitive",
                     sniffrouterClassify(&ts, wildcard_upper_hello, wildcard_upper_len),
                     kSniffClassifyTarget,
                     tls_target) != 0)
    {
        return 1;
    }

    uint8_t  exact_hello[256];
    uint32_t exact_len = make_client_hello(exact_hello, "protected.integration.test");
    if (expect_match(
            "tls exact route", sniffrouterClassify(&ts, exact_hello, exact_len), kSniffClassifyTarget, exact_target) !=
        0)
    {
        return 1;
    }

    uint8_t  exact_upper_hello[256];
    uint32_t exact_upper_len = make_client_hello(exact_upper_hello, "PROTECTED.INTEGRATION.TEST");
    if (expect_match("tls exact case-insensitive",
                     sniffrouterClassify(&ts, exact_upper_hello, exact_upper_len),
                     kSniffClassifyTarget,
                     exact_target) != 0)
    {
        return 1;
    }

    uint8_t  nonmatching_hello[256];
    uint32_t nonmatching_len = make_client_hello(nonmatching_hello, "cover.integration.test");
    if (expect_match("tls nonmatching sni falls back",
                     sniffrouterClassify(&ts, nonmatching_hello, nonmatching_len),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    uint8_t  no_sni_hello[256];
    uint32_t no_sni_len = make_client_hello(no_sni_hello, NULL);
    if (expect_match(
            "tls no-sni falls back", sniffrouterClassify(&ts, no_sni_hello, no_sni_len), kSniffClassifyDefault, NULL) !=
        0)
    {
        return 1;
    }

    uint8_t bad_version_hello[256];
    memoryCopy(bad_version_hello, wildcard_hello, wildcard_hello_len);
    bad_version_hello[2] = 0x04;
    if (expect_match("invalid tls record version",
                     sniffrouterClassify(&ts, bad_version_hello, wildcard_hello_len),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    routes[1].detection   = kSniffDetectionHttp1;
    routes[2].detection   = kSniffDetectionHttp1;
    ts.enabled_detections = kSniffDetectionHttp1;
    if (expect_match("tls disabled for route",
                     sniffrouterClassify(&ts, wildcard_hello, wildcard_hello_len),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    routes[1].detection   = kSniffDetectionHttp1 | kSniffDetectionTlsClientHello;
    routes[2].detection   = kSniffDetectionHttp1 | kSniffDetectionTlsClientHello;
    ts.enabled_detections = kSniffDetectionHttp1 | kSniffDetectionTlsClientHello;
    if (expect_match("combined detection route",
                     sniffrouterClassify(&ts, wildcard_hello, wildcard_hello_len),
                     kSniffClassifyTarget,
                     tls_target) != 0)
    {
        return 1;
    }
    if (expect_match("first match before overlapping wildcard",
                     sniffrouterClassify(&ts, http_request, sizeof(http_request) - 1),
                     kSniffClassifyTarget,
                     http_target) != 0)
    {
        return 1;
    }

    // Reverse-link handshake detection.
    tunnel_t *reverse_target = (tunnel_t *) (uintptr_t) 0x30;

    sniffrouter_route_t reverse_routes[] = {
        {
            .tunnel        = http_target,
            .domains       = routes[0].domains,
            .domains_count = 1,
            .detection     = kSniffDetectionHttp1,
        },
        {
            .tunnel        = reverse_target,
            .domains       = NULL,
            .domains_count = 0,
            .detection     = kSniffDetectionReverse,
        },
    };

    sniffrouter_tstate_t reverse_ts = {
        .routes             = reverse_routes,
        .routes_count       = 2,
        .enabled_detections = kSniffDetectionHttp1 | kSniffDetectionReverse,
    };

    uint8_t handshake[8192];
    if (reverseclientHandshakeLength == 0 || reverseclientHandshakeLength + 16U > sizeof(handshake))
    {
        fprintf(stderr, "reverse handshake test buffer is too small\n");
        return 1;
    }
    memoryCopy(handshake, reverseclientHandshakeBytes, reverseclientHandshakeLength);
    memorySet(handshake + reverseclientHandshakeLength, 0x55, 16U);

    if (expect_match("reverse handshake route",
                     sniffrouterClassify(&reverse_ts, handshake, reverseclientHandshakeLength),
                     kSniffClassifyTarget,
                     reverse_target) != 0)
    {
        return 1;
    }

    if (expect_match("reverse handshake with trailer",
                     sniffrouterClassify(&reverse_ts, handshake, reverseclientHandshakeLength + 16U),
                     kSniffClassifyTarget,
                     reverse_target) != 0)
    {
        return 1;
    }

    if (expect_match("reverse handshake partial falls back",
                     sniffrouterClassify(&reverse_ts, handshake, reverseclientHandshakeLength - 1U),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    uint8_t broken_handshake[8192];
    memoryCopy(broken_handshake, reverseclientHandshakeBytes, reverseclientHandshakeLength);
    broken_handshake[reverseclientHandshakeLength / 2U] ^= 0x01U;
    if (expect_match("reverse handshake interrupted falls back",
                     sniffrouterClassify(&reverse_ts, broken_handshake, reverseclientHandshakeLength),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    if (expect_match("http route beside reverse route",
                     sniffrouterClassify(&reverse_ts, http_request, (uint32_t) sizeof(http_request) - 1U),
                     kSniffClassifyTarget,
                     http_target) != 0)
    {
        return 1;
    }

    reverse_routes[1].detection     = kSniffDetectionHttp1 | kSniffDetectionReverse;
    reverse_routes[1].domains       = routes[0].domains;
    reverse_routes[1].domains_count = 1;
    if (expect_match("combined http+reverse matches handshake",
                     sniffrouterClassify(&reverse_ts, handshake, reverseclientHandshakeLength),
                     kSniffClassifyTarget,
                     reverse_target) != 0)
    {
        return 1;
    }

    reverse_routes[1].detection   = kSniffDetectionHttp1;
    reverse_ts.enabled_detections = kSniffDetectionHttp1;
    if (expect_match("reverse detection disabled falls back",
                     sniffrouterClassify(&reverse_ts, handshake, reverseclientHandshakeLength),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    uint8_t    custom_handshake[32];
    const char custom_secret[] = "unit-secret";
    for (uint32_t i = 0; i < (uint32_t) sizeof(custom_handshake); ++i)
    {
        custom_handshake[i] = reverseclientHandshakeBytes[i % reverseclientHandshakeLength] ^
                              (uint8_t) custom_secret[i % ((uint32_t) sizeof(custom_secret) - 1U)];
    }

    reverse_routes[1].detection     = kSniffDetectionReverse;
    reverse_routes[1].domains       = NULL;
    reverse_routes[1].domains_count = 0;

    sniffrouter_tstate_t custom_reverse_ts = {
        .routes                   = reverse_routes,
        .routes_count             = 2,
        .enabled_detections       = kSniffDetectionHttp1 | kSniffDetectionReverse,
        .reverse_handshake_bytes  = custom_handshake,
        .reverse_handshake_length = (uint32_t) sizeof(custom_handshake),
    };

    if (expect_match("custom reverse handshake route",
                     sniffrouterClassify(&custom_reverse_ts, custom_handshake, (uint32_t) sizeof(custom_handshake)),
                     kSniffClassifyTarget,
                     reverse_target) != 0)
    {
        return 1;
    }

    if (expect_match("default reverse handshake misses custom route",
                     sniffrouterClassify(&custom_reverse_ts, handshake, reverseclientHandshakeLength),
                     kSniffClassifyDefault,
                     NULL) != 0)
    {
        return 1;
    }

    if (expect_match(
            "custom reverse partial falls back",
            sniffrouterClassify(&custom_reverse_ts, custom_handshake, (uint32_t) sizeof(custom_handshake) - 1U),
            kSniffClassifyDefault,
            NULL) != 0)
    {
        return 1;
    }

    return 0;
}

int main(void)
{
    if (testRouteSettings() != 0)
        return 1;

    static const char *const entries[] = {
        "{\"domain\":\"api.example.test\",\"detection\":\"http1\"}",
        "{\"domain\":\"*.example.test\",\"detection\":\"tls\"}",
        "{\"domain\":\"protected.integration.test\",\"detection\":\"tls\"}",
    };
    sniffrouter_tstate_t ts = {.routes_count = ARRAY_SIZE(entries),
                               .routes       = memoryAllocateZero(sizeof(sniffrouter_route_t) * ARRAY_SIZE(entries))};
    for (uint32_t i = 0; i < ts.routes_count; ++i)
    {
        cJSON     *item  = cJSON_Parse(entries[i]);
        const bool valid = item != NULL && sniffrouterLoadRouteMatch(&ts, item, i);
        cJSON_Delete(item);
        if (! valid)
        {
            fprintf(stderr, "cannot load route %s\n", entries[i]);
            sniffrouterRouteTableDestroy(&ts);
            return 1;
        }
    }
    const int result = testClassifications(ts);
    sniffrouterRouteTableDestroy(&ts);
    return result;
}
