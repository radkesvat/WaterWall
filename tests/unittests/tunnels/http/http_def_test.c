/*
 * Exercise the shared HTTP lookup tables and HTTP/2 frame header bytes.
 * The node fixtures cover JSON parsing and session behavior.
 * CTest: waterwall.http_def_unit
 */
#include "HttpCommon/http1.h"
#include "HttpCommon/http2_def.h"
#include "HttpCommon/http_def.h"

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
    checkFrameHeader();
    return 0;
}
