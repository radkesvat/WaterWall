/*
 * Covers: http proxy common parser; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: parse, connectionGrammar, trailerNames
 * CTest: waterwall.http_proxy_common_parser_unit
 */
#include "HttpProxyCommon/parser.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static unsigned parse(const char *wire, hp_response_context_t context, hps_header_t *header)
{
    char   storage[32769];
    size_t length = stringLength(wire);
    require(length < sizeof(storage), "fixture capacity");
    memoryCopy(storage, wire, length + 1);
    return hpParseResponse(storage, length, context, header);
}

static void connectionGrammar(void)
{
    const struct
    {
        const char *value;
        unsigned    status;
    } cases[] = {{"X-Ok, hOsT", 400},
                 {"Content-Length", 400},
                 {"Transfer-Encoding", 400},
                 {"Proxy-Authorization", 400},
                 {"Expect", 400},
                 {"X-Ok Y", 400},
                 {"X-Ok, \"quoted\"", 400},
                 {"Host, uPgRaDe", 501},
                 {"Upgrade, invalid/", 400}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        char         wire[256];
        hps_header_t header;
        stringNPrintf(
            wire, sizeof(wire), "HTTP/1.1 200 OK\r\nConnection: X-First\r\nConnection: %s\r\n\r\n", cases[i].value);
        require(hpParseResponse(wire, stringLength(wire), kHpResponseToConnect, &header) == cases[i].status,
                cases[i].value);
    }
}

static void trailerNames(void)
{
    const struct
    {
        unsigned              status;
        hp_response_context_t context;
        const char           *connection;
        hps_body_kind_t       kind;
    } cases[] = {{200, kHpResponseToConnect, "Connection: X-Hop\r\n", kHpsBodyDone},
                 {200, kHpResponseToHead, "Connection: X-Hop\r\n", kHpsBodyDone},
                 {304, kHpResponseOrdinary, "Connection: X-Hop\r\n", kHpsBodyDone},
                 {200, kHpResponseOrdinary, "", kHpsBodyChunked},
                 {200, kHpResponseOrdinary, "Connection:\r\nConnection: , \t,,\r\n", kHpsBodyChunked}};
    char         wire[2048];
    hps_header_t header;
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        stringNPrintf(wire,
                      sizeof(wire),
                      "HTTP/1.1 %u OK\r\n%sTransfer-Encoding: chunked\r\n\r\n",
                      cases[i].status,
                      cases[i].connection);
        require(! hpParseResponse(wire, stringLength(wire), cases[i].context, &header) &&
                    header.body.kind == cases[i].kind && ! hpCopyTrailerNames(&header),
                "saved trailer names without a chunked body and nominations");
    }

    /* A 205 can carry a zero chunk and trailers. The field count does not bound its nominations. */
    stringCopy(wire, "HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\nConnection: ");
    size_t n = stringLength(wire);
    for (unsigned i = 0; i < kHpsFieldLimit; ++i)
        require(stringAppendFormat(wire, sizeof(wire), &n, "X-%u,", i), "fixture capacity");
    require(stringAppendFormat(wire, sizeof(wire), &n, "X-Last\r\n\r\n"), "fixture capacity");
    require(! hpParseResponse(wire, n, kHpResponseOrdinary, &header), "chunked 205");
    hps_body_t body  = header.body;
    char      *names = hpCopyTrailerNames(&header);
    memoryZero(wire, sizeof(wire));
    memoryZero(&header, sizeof(header));
    size_t     used;
    bool       emit;
    hps_body_t invalid = body;
    require(hpsBodyStep(&invalid, (const unsigned char *) "1\r\n", 3, true, names, &used, &emit) == kHpBodyInvalid,
            "205 allowed a nonempty chunk");
    require(names && hpsBodyStep(&body, (const unsigned char *) "0\r\n", 3, true, names, &used, &emit) == 1,
            "205 lost trailer context");
    const unsigned char last[] = "x-LAST: 1\r\n";
    invalid                    = body;
    require(hpsBodyStep(&invalid, last, sizeof(last) - 1, true, names, &used, &emit) == kHpBodyInvalid,
            "lost a nomination beyond the header field limit");
    require(hpsBodyStep(&body, (const unsigned char *) "\r\n", 2, true, names, &used, &emit) == 1 &&
                body.kind == kHpsBodyDone && ! emit,
            "205 empty trailer section did not finish");
    hpClearTrailerNames(&names);
    require(! names, "cleared names still attached");
}

int main(void)
{
    testCaseSet("http_proxy_common_parser_test");
    connectionGrammar();
    trailerNames();
    hps_header_t header;
    const char  *framing[] = {"Content-Length: 7\r\n",
                              "Transfer-Encoding: chunked\r\n",
                              "Content-Length: 7\r\nTransfer-Encoding: chunked\r\n",
                              "Content-Length: invalid\r\nContent-Length: 99\r\nTransfer-Encoding: gzip\r\n"};
    char         wire[1024];
    for (unsigned status = 200; status < 300; ++status)
        for (size_t i = 0; i < ARRAY_SIZE(framing); ++i)
        {
            stringNPrintf(wire, sizeof(wire), "HTTP/1.1 %u Success\r\n%s\r\n", status, framing[i]);
            require(! parse(wire, kHpResponseToConnect, &header) && header.status == status &&
                        header.body.kind == kHpsBodyDone,
                    "CONNECT success interpreted framing");
        }
    require(parse("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n",
                  kHpResponseOrdinary,
                  &header) != 0,
            "ordinary ambiguous framing accepted");
    require(parse("HTTP/1.1 407 Denied\r\nContent-Length: invalid\r\n\r\n", kHpResponseToConnect, &header) != 0,
            "CONNECT failure bypassed framing");
    require(! parse("HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n", kHpResponseToHead, &header) &&
                header.body.kind == kHpsBodyDone,
            "HEAD body admitted");
    require(! parse("HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n", kHpResponseOrdinary, &header) &&
                header.body.kind == kHpsBodyFixed && header.body.remaining == 999,
            "fixed body lost");
    const char *invalid[] = {"HTTP/1.0 200 OK\r\n\r\n",
                             "HTTP/2.0 200 OK\r\n\r\n",
                             "HTTP/1.1 101 Switching Protocols\r\n\r\n",
                             "HTTP/1.1 200 OK\r\nUpgrade: websocket\r\n\r\n",
                             "HTTP/1.1 200 OK\r\nContent-Length : 9\r\n\r\n",
                             "HTTP/1.1 200 OK\r\nContent-Length: 9\rInjected: yes\r\n\r\n",
                             "HTTP/1.1 200 OK\r\n Content-Length: 9\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
        for (unsigned context = kHpResponseOrdinary; context <= kHpResponseToConnect; ++context)
            require(parse(invalid[i], (hp_response_context_t) context, &header) != 0, invalid[i]);
    char legacy[] = "HTTP/1.0 200 OK\r\n\r\n";
    require(! hpsParseHeader(legacy, sizeof(legacy) - 1, true, false, &header) && header.http10,
            "server HTTP/1.0 admission changed");
    return 0;
}
