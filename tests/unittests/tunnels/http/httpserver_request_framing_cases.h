#pragma once

#include "fixtures/assertions.h"
/* Both server fixtures deliver these complete field lines in one or two reads.
 * The body starts in the read that completes the header. */
#define HTTP_TEST_ZEROS       "0000000000000000000000000000000000000000000000000000000000000000"
#define HTTP_TEST_LONG_LENGTH "Content-Length: " HTTP_TEST_ZEROS HTTP_TEST_ZEROS HTTP_TEST_ZEROS HTTP_TEST_ZEROS

typedef enum request_result_e
{
    kRejectRequest,
    kEmptyRequest,
    kFixedRequest,
    kMaxLengthRequest,
    kChunkedRequest
} request_result_t;

static void checkRequestFraming(void (*check)(const char *, size_t, size_t, request_result_t))
{
    static const struct
    {
        const char      *fields;
        request_result_t result;
    } cases[] = {
        {"Content-Length: 2\r\ncOnTeNt-LeNgTh: 3\r\n", kRejectRequest},
        {"Content-Length: 2\r\nContent-Length: 2x\r\n", kRejectRequest},
        {"Content-Length:\r\n", kRejectRequest},
        {"Content-Length: +2\r\n", kRejectRequest},
        {"Content-Length: -0\r\n", kRejectRequest},
        {"Content-Length: 2, 1\r\n", kRejectRequest},
        {"Content-Length: 2,\r\n", kRejectRequest},
        {"Content-Length: 9223372036854775808\r\n", kRejectRequest},
        {HTTP_TEST_LONG_LENGTH "2x\r\n", kRejectRequest},
        {"Transfer-Encoding: gzip\r\n", kRejectRequest},
        {"Transfer-Encoding: \t\r\n", kRejectRequest},
        {"Transfer-Encoding: chunked, chunked\r\n", kRejectRequest},
        {"Transfer-Encoding: chunked\r\ntRaNsFeR-EnCoDiNg: chunked\r\n", kRejectRequest},
        {"Transfer-Encoding: gzip, chunked\r\n", kRejectRequest},
        {"Transfer-Encoding: chunked, gzip\r\n", kRejectRequest},
        {"Transfer-Encoding: chunked; x=1\r\n", kRejectRequest},
        {"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", kRejectRequest},
        {"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n", kRejectRequest},
        {"Connection: Upgrade\r\nUpgrade: fixture\r\nTransfer-Encoding: unknown\r\n", kRejectRequest},
        {"", kEmptyRequest},
        {"Content-Length: 2\r\n", kFixedRequest},
        {"Content-Length: 9223372036854775807\r\n", kMaxLengthRequest},
        {"Content-Length: 02\r\nX-Note:\r\ncoNTent-lEngth:\t2 \t\r\n", kFixedRequest},
        {"Content-Length: 2, \t002\r\nContent-Length: 2\r\n", kFixedRequest},
        {"Content-Length-Other: 3\r\nX-Transfer-Encoding: chunked\r\n" HTTP_TEST_LONG_LENGTH "2\r\n", kFixedRequest},
        {"Content-Length: 0\r\nContent-Length: 00\r\n", kEmptyRequest},
        {"tRansfer-EnCoding:\tCHunkED \t\r\n", kChunkedRequest},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        const request_result_t result = cases[i].result;
        char                   wire[512];
        const int              n =
            snprintf(wire, sizeof(wire), "POST /upload?id=pair HTTP/1.1\r\nHost: unit.test\r\n%s\r\n", cases[i].fields);
        static const char chunk[] = "2\r\n\0\xff\r\n0\r\n\r\n";
        const size_t      body    = result == kChunkedRequest ? sizeof(chunk) - 1 : result == kEmptyRequest ? 0 : 2;
        twfRequire(n > 0 && n + body <= sizeof(wire), "request fixture overflow");
        memoryCopy(wire + n, result == kChunkedRequest ? chunk : "\0\xff", body);
        check(wire, n + body, 0, result);
        check(wire, n + body, n - 3, result);
    }
}

#undef HTTP_TEST_LONG_LENGTH
#undef HTTP_TEST_ZEROS
