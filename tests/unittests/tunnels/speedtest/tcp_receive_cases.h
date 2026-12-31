#pragma once

#include "tunnel_admission.h"

/* A full DATA piece uses the same allocation whether or not it carries
 * the header. Check this at the receiver after any queued handoff. */
static void requireDataPiece(line_t *line, const sbuf_t *buf, size_t body, size_t header)
{
    buffer_pool_t    *pool = lineGetBufferPool(line);
    buffer_pool_fit_t fit;
    twfRequire(bufferpoolQueryBestFit(pool, body, bufferpoolGetLargeBufferPadding(pool), &fit) &&
                   sbufGetInitialHeadroom(buf) == fit.left_padding &&
                   sbufGetHeadroom(buf) + header == fit.left_padding && sbufGetLength(buf) == body + header &&
                   sbufGetQueueCharge(buf) == fit.allocation_charge && tunnelStreamBufferFits(buf),
               "DATA piece exceeded the body allocation or misplaced its header");
}

// Start with warmup 0. Include measured DATA 0 unless testing the next warmup.
// Check the next frame before any later DATA or REPORT could hide a premature END.
typedef enum
{
    kTestData,
    kTestNextWarmup,
    kTestWarmup,
    kTestEnd
} speedtest_input_t;

typedef struct
{
    const char       *name;
    speedtest_input_t type;
    uint64_t          sequence;
    uint64_t          bytes;
    uint64_t          packets;
} speedtest_bad_frame_t;

static const speedtest_bad_frame_t bad_tcp_frames[] = {
    {"TCP duplicate warmup", kTestNextWarmup, 0, 0, 0},
    {"TCP skipped warmup", kTestNextWarmup, 2, 0, 0},
    {"TCP duplicate DATA", kTestData, 0, 0, 0},
    {"TCP skipped DATA", kTestData, 2, 0, 0},
    {"TCP warmup after measured DATA", kTestWarmup, 1, 0, 0},
    {"TCP early END", kTestEnd, 2, 512, 2},
    {"TCP END with a stale sequence", kTestEnd, 0, 256, 1},
    {"TCP END with a wrong byte count", kTestEnd, 1, 255, 1},
    {"TCP END with a wrong packet count", kTestEnd, 1, 256, 2},
};

/* A control is parsed as one unit. Its header and any partial body stay
 * charged, but the writer must be able to supply the remainder. */
static void requireIncompleteControl(tunnel_t *receiver, line_t *line, bool up, size_t bytes)
{
    twfRequire(lineIsAlive(line) && tunnelInputBytes(receiver, line, up) == bytes &&
                   lineInputCost(line, up).bytes == bytes && lineInputCost(line, up).charge != 0 &&
                   lineDrainableCost(line, up).charge == 0,
               "an incomplete TCP control advanced its cursor, escaped accounting or blocked its writer");
}

typedef struct
{
    bool     verify;
    uint32_t corrupt_boundary; // Change the byte on each side, or zero for intact DATA.
    uint32_t length;
} speedtest_large_receive_t;

enum
{
    kTestDataBodySize  = 16U << 20,
    kTestDataPieceSize = kTunnelPayloadHandoffBytes - 3U
};

static const speedtest_large_receive_t large_receives[] = {
    {false, kSpeedTestVerifyChunk, kTestDataBodySize},
    {true, 0, kTestDataBodySize},
    {true, kSpeedTestVerifyChunk, kTestDataBodySize},
    {true, 2 * kTestDataPieceSize, kTestDataBodySize},
    {true, 0, kTestDataBodySize - 1},
    {true, kSpeedTestVerifyChunk, kTestDataBodySize - 1},
    {false, 0, 0}, // The header commits a body even before its first byte arrives.
};

static sbuf_t *largeDataPiece(line_t *line, const speedtest_large_receive_t *test, uint32_t seed, uint32_t offset)
{
    // Do not align delivery boundaries with the verifier's chunk size.
    const uint32_t length = min(test->length - offset, (uint32_t) kTestDataPieceSize);
    sbuf_t        *piece  = speedtestBuffer(line, length);
    uint8_t       *bytes  = sbufGetMutablePtr(piece);
    speedtestFillPattern(bytes, length, seed + offset);
    const uint32_t boundary = test->corrupt_boundary;
    if (boundary > offset && boundary <= offset + length)
        bytes[boundary - offset - 1] ^= 0x80;
    if (boundary && boundary >= offset && boundary < offset + length)
        bytes[boundary - offset] ^= 0x80;
    return piece;
}
