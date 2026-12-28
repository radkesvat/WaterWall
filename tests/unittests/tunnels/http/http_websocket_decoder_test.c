/*
 * Covers: shared WebSocket incremental body decoding and bounded control frames.
 * Setup: Managed TCP wire and a bounded decoded HTTP/2 DATA source.
 * Checks: Header splits, masked slice offsets, progressive 1 GiB declarations,
 *         early invalid-header rejection, empty/control/coalesced frame order.
 * Limits: Node input admission, HTTP/2 pumping and callback closure are covered
 *         by the HTTP transport fixtures.
 * CTest: waterwall.http_websocket_decoder_unit.
 */
#include "HttpCommon/receive.h"
#include "http_input_fixture.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static const uint8_t kMask[4] = {0x17, 0x82, 0xE3, 0x49};

static uint8_t pattern(size_t offset)
{
    return (uint8_t) ((offset * 131U + 29U) % 251U);
}

static size_t makeHeader(uint8_t *header, uint8_t opcode, bool fin, bool masked, uint64_t length)
{
    header[0] = (uint8_t) ((fin ? 0x80U : 0U) | opcode);
    size_t count;
    if (length <= 125)
    {
        header[1] = (uint8_t) length;
        count     = 2;
    }
    else if (length <= UINT16_MAX)
    {
        header[1] = 126;
        header[2] = (uint8_t) (length >> 8);
        header[3] = (uint8_t) length;
        count     = 4;
    }
    else
    {
        header[1] = 127;
        for (size_t i = 0; i < 8; ++i)
            header[2 + i] = (uint8_t) (length >> (56 - 8 * i));
        count = 10;
    }
    if (masked)
    {
        header[1] |= 0x80U;
        memoryCopy(header + count, kMask, sizeof(kMask));
        count += sizeof(kMask);
    }
    return count;
}

typedef struct websocket_step_s
{
    http_websocket_decoder_t *decoder;
    bool                      masked, allow_data;
    sbuf_t                  **out;
    http_websocket_result_t   result;
} websocket_step_t;

static void decodeWebSocket(stream_input_t *stream, void *argument)
{
    websocket_step_t *step       = argument;
    unsigned          steps_left = 64;
    step->result                 = httpWebSocketDecoderStep(step->decoder,
                                            (http_websocket_input_t) {.wire = stream},
                                            step->masked,
                                            step->allow_data,
                                            &steps_left,
                                            step->out);
}

static http_websocket_result_t websocketStep(http_websocket_decoder_t *decoder, http_test_wire_t *wire, bool masked,
                                             bool allow_data, sbuf_t **out)
{
    websocket_step_t step = {.decoder = decoder, .masked = masked, .allow_data = allow_data, .out = out};
    httpTestRun(wire, decodeWebSocket, &step);
    return step.result;
}

static void pushBody(http_test_wire_t *wire, uint32_t offset, uint32_t length, bool masked)
{
    while (length)
    {
        const uint32_t count = min(length, (uint32_t) kTunnelPayloadHandoffBytes);
        sbuf_t        *buf   = bufferpoolGetBestFit(wire->pool, count, bufferpoolGetLargeBufferPadding(wire->pool));
        sbufSetLength(buf, count);
        for (uint32_t i = 0; i < count; ++i)
            sbufGetMutablePtr(buf)[i] = pattern(offset + i) ^ (masked ? kMask[(offset + i) & 3U] : 0);
        httpTestPush(wire, buf);
        offset += count;
        length -= count;
    }
}

static void checkBody(sbuf_t *out, size_t offset, uint32_t maximum)
{
    require(out != NULL && sbufGetLength(out) > 0 && sbufGetLength(out) <= maximum,
            "decoder returned an empty or oversized body slice");
    const uint8_t *bytes = sbufGetRawPtr(out);
    for (uint32_t i = 0; i < sbufGetLength(out); ++i)
        require(bytes[i] == pattern(offset + i), "decoded body bytes or masking position changed");
}

static void caseHeaderSplitsAndLengths(buffer_pool_t *pool, bool masked)
{
    testCaseSet("WebSocket header splits and frame-length encodings");
    const uint32_t lengths[] = {0, 1, 125, 126, 65535, 65536};
    for (size_t index = 0; index < ARRAY_SIZE(lengths); ++index)
    {
        uint8_t header[14];
        size_t  header_size = makeHeader(header, 2, true, masked, lengths[index]);
        for (size_t split = 1; split < header_size; ++split)
        {
            http_test_wire_t         stream = httpTestOpen();
            http_websocket_decoder_t state  = {0};
            sbuf_t                  *out    = NULL;
            httpTestBytes(&stream, header, (uint32_t) split);
            require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketNeedMore,
                    "partial WebSocket header did not wait");
            require(out == NULL && ! state.active && httpTestLength(&stream) == split,
                    "partial WebSocket header was consumed");
            httpTestBytes(&stream, header + split, (uint32_t) (header_size - split));
            if (lengths[index] != 0)
                pushBody(&stream, 0, lengths[index], masked);
            uint32_t received = 0;
            while (received < lengths[index])
            {
                require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketData,
                        "complete data frame did not produce a body slice");
                checkBody(out, received, kHttpWebSocketBodySliceBytes);
                received += sbufGetLength(out);
                require(state.remaining == lengths[index] - received,
                        "body state was not advanced before returning output");
                require(state.active == (received < lengths[index]), "completed frame state remained active");
                bufferpoolReuseBuffer(pool, out);
            }
            require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketNeedMore && out == NULL,
                    "empty stream produced an event");
            require(! state.active && httpTestLength(&stream) == 0, "frame was not completely consumed");
            httpTestClose(&stream);
        }
    }
}

static void caseLargeDeclaration(buffer_pool_t *pool, bool masked, bool coalesced)
{
    testCaseSet("WebSocket 1 GiB declaration delivers 4 MiB progressively");
    http_test_wire_t         stream   = httpTestOpen();
    http_websocket_decoder_t state    = {0};
    const uint32_t           declared = 1U << 30;
    const uint32_t           provided = 4U << 20;
    uint8_t                  header[14];
    size_t                   header_size = makeHeader(header, 2, false, masked, declared);
    httpTestBytes(&stream, header, (uint32_t) header_size);
    uint32_t       sent = 0, received = 0, iterations = 0;
    const uint32_t chunks[] = {1, 2, 3, 7, 4099, 32769};
    while (sent < provided)
    {
        uint32_t chunk = coalesced ? provided : chunks[iterations++ % ARRAY_SIZE(chunks)];
        chunk          = min(chunk, provided - sent);
        pushBody(&stream, sent, chunk, masked);
        sent += chunk;
        for (;;)
        {
            sbuf_t                 *out    = NULL;
            http_websocket_result_t result = websocketStep(&state, &stream, masked, true, &out);
            if (result == kHttpWebSocketNeedMore)
                break;
            require(result == kHttpWebSocketData, "large valid frame did not stream immediately");
            checkBody(out, received, kHttpWebSocketBodySliceBytes);
            received += sbufGetLength(out);
            require(state.remaining == declared - received && state.active,
                    "partial frame state was not published before output");
            bufferpoolReuseBuffer(pool, out);
        }
        require(received == sent && httpTestLength(&stream) == 0 && lineInputCost(stream.line, true).charge == 0,
                "decoder retained an incomplete data-frame body");
    }
    require(received == provided, "large frame lost application bytes");
    httpTestClose(&stream);
}

static void caseControlAndCoalescedFrames(buffer_pool_t *pool, bool masked)
{
    testCaseSet("WebSocket control frames stay whole and preserve coalesced order");
    http_test_wire_t              stream    = httpTestOpen();
    http_websocket_decoder_t      state     = {0};
    const uint8_t                 opcodes[] = {2, 1, 0, 9, 10, 8};
    const http_websocket_result_t results[] = {kHttpWebSocketNeedMore,
                                               kHttpWebSocketData,
                                               kHttpWebSocketData,
                                               kHttpWebSocketPing,
                                               kHttpWebSocketPong,
                                               kHttpWebSocketClose};
    for (size_t i = 0; i < ARRAY_SIZE(opcodes); ++i)
    {
        uint8_t  header[14];
        uint32_t length = i == 0 || i == 4 ? 0 : (i == 3 ? 125 : 3);
        size_t   count  = makeHeader(header, opcodes[i], true, masked, length);
        httpTestBytes(&stream, header, (uint32_t) count);
        if (length != 0)
            pushBody(&stream, 0, length, masked);
    }
    for (size_t i = 1; i < ARRAY_SIZE(opcodes); ++i)
    {
        sbuf_t *out = NULL;
        require(websocketStep(&state, &stream, masked, true, &out) == results[i], "coalesced event ordering changed");
        require(! state.active && state.remaining == 0, "complete event returned before resetting state");
        if (i == 4)
            require(out == NULL, "empty pong allocated an application buffer");
        else
        {
            checkBody(out, 0, 125);
            require(sbufGetLength(out) == (i == 3 ? 125U : 3U), "control frame was split");
            bufferpoolReuseBuffer(pool, out);
        }
    }
    httpTestClose(&stream);

    stream = httpTestOpen();
    uint8_t header[14];
    size_t  count = makeHeader(header, 9, true, masked, 125);
    httpTestBytes(&stream, header, (uint32_t) count);
    pushBody(&stream, 0, 124, masked);
    sbuf_t *out = NULL;
    require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketNeedMore && out == NULL,
            "incomplete ping was delivered");
    require(state.active && state.remaining == 125 && httpTestLength(&stream) == 124,
            "incomplete control frame body was consumed");
    pushBody(&stream, 124, 1, masked);
    require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketPing,
            "completed ping did not produce an event");
    checkBody(out, 0, 125);
    require(sbufGetLength(out) == 125 && ! state.active, "completed ping state or length changed");
    bufferpoolReuseBuffer(pool, out);
    httpTestClose(&stream);
}

static void caseInvalidHeaders(buffer_pool_t *pool, bool masked)
{
    testCaseSet("WebSocket invalid declarations fail before waiting for bodies");
    struct
    {
        uint8_t  opcode;
        bool     fin;
        bool     wrong_mask;
        uint64_t length;
    } cases[] = {{2, true, false, (uint64_t) UINT32_MAX + 1},
                 {2, true, false, UINT64_MAX},
                 {9, true, false, 126},
                 {8, false, false, 0},
                 {3, true, false, 1},
                 {11, true, false, 0},
                 {2, true, true, 1}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        http_test_wire_t         stream = httpTestOpen();
        http_websocket_decoder_t state  = {0};
        uint8_t                  header[14];
        bool                     wire_masked = masked != cases[i].wrong_mask;
        size_t count = makeHeader(header, cases[i].opcode, cases[i].fin, wire_masked, cases[i].length);
        /* Even a missing mask key must not defer an already-invalid declaration. */
        httpTestBytes(&stream, header, (uint32_t) (count - (wire_masked ? 4 : 0)));
        sbuf_t *out = NULL;
        require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketError && out == NULL,
                "invalid WebSocket declaration waited for body bytes");
        require(! state.active, "invalid header published active body state");
        httpTestClose(&stream);
    }

    http_test_wire_t         stream = httpTestOpen();
    http_websocket_decoder_t state  = {0};
    uint8_t                  header[14];
    size_t                   count = makeHeader(header, 2, true, masked, UINT32_MAX);
    httpTestBytes(&stream, header, (uint32_t) count);
    pushBody(&stream, 0, 3, masked);
    sbuf_t *out = NULL;
    require(websocketStep(&state, &stream, masked, true, &out) == kHttpWebSocketData,
            "supported UINT32_MAX declaration was rejected");
    checkBody(out, 0, 3);
    require(state.remaining == UINT32_MAX - 3U, "maximum frame remaining length overflowed");
    bufferpoolReuseBuffer(pool, out);
    httpTestClose(&stream);
}

/* A held data body stays at the same offset. A control frame already
 * at the cursor remains eligible under that same application pressure. */
static void caseDataYield(buffer_pool_t *pool, bool masked)
{
    testCaseSet("WebSocket yields data until a permitted turn while controls stay eligible");
    http_test_wire_t         wire    = httpTestOpen();
    http_websocket_decoder_t decoder = {0};
    uint8_t                  header[14];
    size_t                   size = makeHeader(header, 9, true, masked, 1);
    httpTestBytes(&wire, header, size);
    pushBody(&wire, 0, 1, masked);
    size = makeHeader(header, 2, true, masked, 7);
    httpTestBytes(&wire, header, size);
    pushBody(&wire, 0, 7, masked);
    sbuf_t *out = NULL;
    require(websocketStep(&decoder, &wire, masked, false, &out) == kHttpWebSocketPing,
            "a data hold stopped a leading control");
    checkBody(out, 0, 1);
    bufferpoolReuseBuffer(pool, out);
    for (unsigned i = 0; i < 2; ++i)
    {
        require(websocketStep(&decoder, &wire, masked, false, &out) == kHttpWebSocketYield && ! out && decoder.active &&
                    decoder.remaining == 7 && ! decoder.mask_offset && httpTestLength(&wire) == 7,
                "a repeated data hold consumed masked input or returned a duplicate body");
    }
    require(websocketStep(&decoder, &wire, masked, true, &out) == kHttpWebSocketData && ! httpTestLength(&wire),
            "held data did not resume without another read");
    checkBody(out, 0, 7);
    bufferpoolReuseBuffer(pool, out);
    httpTestClose(&wire);
}

static void caseDecodedInput(buffer_pool_t *pool, bool masked)
{
    testCaseSet("WebSocket over HTTP/2 keeps only the decoded DATA batch and control remainder");
    http_receive_t               receive = {0};
    http_websocket_decoder_t     decoder = {0};
    const http_websocket_input_t input   = {.decoded = &receive.decoded, .pool = pool};
    uint8_t                      frame[14 + 125];
    const size_t                 header = makeHeader(frame, 9, true, masked, 125);
    for (size_t i = 0; i < 125; ++i)
        frame[header + i] = pattern(i) ^ (masked ? kMask[i & 3U] : 0);
    sbuf_t  *out        = NULL;
    unsigned steps_left = 0;
    require(httpReceiveWebSocketPush(&receive, pool, frame, 1) &&
                httpWebSocketDecoderStep(&decoder, input, masked, false, &steps_left, &out) == kHttpWebSocketNeedMore &&
                ! out && httpReceiveWebSocketPush(&receive, pool, frame + 1, header + 123) &&
                httpWebSocketDecoderStep(&decoder, input, masked, false, &steps_left, &out) == kHttpWebSocketNeedMore &&
                ! out && sbufGetLength(receive.decoded) == 124,
            "split decoded control did not retain its payload");
    require(httpReceiveWebSocketPush(&receive, pool, frame + header + 124, 1) &&
                httpWebSocketDecoderStep(&decoder, input, masked, false, &steps_left, &out) == kHttpWebSocketYield &&
                ! out && sbufGetLength(receive.decoded) == 125,
            "a spent turn consumed the completed control");
    steps_left = 1;
    require(httpWebSocketDecoderStep(&decoder, input, masked, false, &steps_left, &out) == kHttpWebSocketPing &&
                ! steps_left && ! receive.decoded && sbufGetLength(out) == 125,
            "decoded control lost its last byte");
    checkBody(out, 0, 125);
    bufferpoolReuseBuffer(pool, out);
    httpReceiveDestroy(&receive, pool);
}

int main(void)
{
    httpTestSetup();
    buffer_pool_t *pool = http_test.pool;
    for (unsigned masked = 0; masked < 2; ++masked)
    {
        caseHeaderSplitsAndLengths(pool, masked != 0);
        caseLargeDeclaration(pool, masked != 0, false);
        caseLargeDeclaration(pool, masked != 0, true);
        caseControlAndCoalescedFrames(pool, masked != 0);
        caseInvalidHeaders(pool, masked != 0);
        caseDataYield(pool, masked != 0);
        caseDecodedInput(pool, masked != 0);
    }
    httpTestTeardown();
    puts("http_websocket_decoder_test: all checks passed");
    return 0;
}
