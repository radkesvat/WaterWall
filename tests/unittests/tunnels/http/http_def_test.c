/*
 * Exercise the shared HTTP lookup tables, method sniffing and HTTP/2 frame header bytes.
 * The node fixtures cover JSON parsing and session behavior.
 * CTest: waterwall.http_def_unit
 */
#include "HttpCommon/http1.h"
#include "HttpCommon/http2_def.h"
#include "HttpCommon/http_def.h"
#include "generic_sniffer.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static void checkContentTypes(void)
{
    testCaseSet("HTTP built-in media types");
    for (int i = kContentTypeNone + 1; i < kContentTypeUndefined; ++i)
    {
        const enum http_content_type type = (enum http_content_type) i;
        const char                  *name = httpContentTypeStr(type);
        require(name != NULL && httpContentTypeEnum(name) == type, "media type did not round-trip");
    }

    require(httpContentTypeEnum(NULL) == kContentTypeNone && httpContentTypeEnum("") == kContentTypeNone,
            "missing media type");
    require(httpContentTypeEnum("font/woff2") == kFontWoff2, "woff2 matched the shorter woff prefix");
    require(httpContentTypeEnum("text/plain; charset=utf-8") == kTextPlain, "parameter blocked a complete match");
    require(httpContentTypeEnum(" \tTEXT/Plain\t ; charset=UTF-8") == kTextPlain, "case or whitespace changed type");
    require(httpContentTypeEnum("application/json-patch+json") == kContentTypeUndefined, "matched a subtype prefix");
    require(httpContentTypeEnum("text/plain extra") == kContentTypeUndefined, "accepted trailing words");
    require(httpContentTypeEnum("font/woff20") == kContentTypeUndefined, "accepted extended subtype");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, httpContentTypeStr(httpContentTypeEnum("image/bmp")), "image/bmp", "BMP");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT,
                    httpContentTypeStr(httpContentTypeEnum("image/x-ms-bmp")),
                    "image/x-ms-bmp",
                    "alternate BMP spelling");
}

static void checkMethodsAndStatuses(void)
{
    testCaseSet("HTTP methods and status reasons");
    for (int i = 0; i < kHttpCustomMethod; ++i)
    {
        const enum http_method method = (enum http_method) i;
        const char            *name   = httpMethodStr(method);
        require(name != NULL && httpMethodEnum(name) == method, "method did not round-trip");
    }
    require(httpMethodEnum("M-SEARCH") == kHttpMsearch, "hyphenated method changed");
    require(httpMethodEnum("post") == kHttpCustomMethod, "methods must be case-sensitive");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, httpStatusReasonPhrase(203), "Non-Authoritative Information", "status phrase");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, httpStatusReasonPhrase(299), "OK", "unlisted status within the table");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, httpStatusReasonPhrase(599), "OK", "status outside the table");
}

static void checkMethodSniffing(void)
{
    const uint8_t *host     = NULL;
    uint32_t       host_len = 0;
    for (int i = 0; i < kHttpCustomMethod; ++i)
    {
        const char *name = httpMethodStr((enum http_method) i);
        testCaseSet(name);
        char request[128];
        int  length =
            snprintf(request, sizeof(request), "%s / HTTP/1.1\r\nHost: route.test:80\r\nUpgrade: chat\r\n\r\n", name);
        require(length > 0 && (size_t) length < sizeof(request), "format HTTP request");
        const uint8_t *wire          = (const uint8_t *) request;
        const uint32_t method_length = (uint32_t) strlen(name);
        require(method_length + 1U <= kGenericSnifferMethodDecideBytes,
                "HTTP method exceeds the published prefix bound");
        for (uint32_t n = 0; n <= method_length; ++n)
        {
            require(genericsnifferSniffHttp1Request(wire, n) == kGenericSnifferNeedMore, "split method");
            require(genericsnifferSniffHttp1Host(wire, n, &host, &host_len) == kGenericSnifferNeedMore,
                    "split Host method");
        }
        require(genericsnifferSniffHttp1Request(wire, method_length + 1U) == kGenericSnifferFound, "complete method");
        require(genericsnifferSniffHttp1Host(wire, (uint32_t) length, &host, &host_len) == kGenericSnifferFound &&
                    host_len == sizeof("route.test") - 1U && memcmp(host, "route.test", host_len) == 0,
                "HTTP Host not found");
        require(genericsnifferSniffHttp1UpgradeHeader(wire, (uint32_t) length) == kGenericSnifferFound,
                "Upgrade header not found");
    }

    testCaseSet("HTTP/1 method boundaries");
    static const char *const invalid[] = {"propfind ", "PROPFINDX ", "GETX", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        const uint8_t *wire   = (const uint8_t *) invalid[i];
        const uint32_t length = (uint32_t) strlen(invalid[i]);
        require(genericsnifferSniffHttp1Request(wire, length) == kGenericSnifferMissing, "unexpected HTTP/1 method");
        require(genericsnifferSniffHttp1Host(wire, length, &host, &host_len) == kGenericSnifferMissing,
                "invalid method retained");
    }
}

static void checkFrameHeader(void)
{
    testCaseSet("HTTP/2 frame header fields");
    const uint8_t        expected[] = {0x01, 0x02, 0x03, 0x01, 0x04, 0x23, 0x45, 0x67, 0x89};
    const http2_frame_hd header     = {
            .length = 0x010203, .type = kHttP2Headers, .flags = kHttP2FlagEndHeaders, .stream_id = 0x23456789};
    uint8_t wire[HTTP2_FRAME_HDLEN];
    http2FrameHdPack(&header, wire);
    TEST_EQUAL_BYTES(TEST_FAILURE_EXIT, wire, expected, sizeof(expected), "encoded header");
    http2_frame_hd decoded;
    http2FrameHdUnpack(wire, &decoded);
    require(decoded.length == header.length && decoded.type == header.type && decoded.flags == header.flags &&
                decoded.stream_id == header.stream_id,
            "decoded header");
}

static void checkHeaderGrowth(void)
{
    testCaseSet("HTTP/1 outgoing headers grow once within the fixed size limit");
    http1_header_t header = http1HeaderCreate();
    require(http1Append(&header, "GET / HTTP/1.1\r\n") && header.capacity == 1024, "ordinary header storage");
    const size_t prefix = header.length;
    require(http1Append(&header, "%0*d", (int) (kHttp1MaxHeaderBytes - prefix - 1), 7), "field retry failed");
    require(header.length == kHttp1MaxHeaderBytes - 1 && header.data[header.length - 1] == '7' &&
                memcmp(header.data, "GET / HTTP/1.1\r\n", prefix) == 0,
            "header prefix or field changed on growth");
    require(! http1Append(&header, "x") && header.length == kHttp1MaxHeaderBytes - 1, "oversize header accepted");
    memoryFree(header.data);
}

int main(void)
{
    checkHeaderGrowth();
    checkContentTypes();
    checkMethodsAndStatuses();
    checkMethodSniffing();
    checkFrameHeader();
    return 0;
}
