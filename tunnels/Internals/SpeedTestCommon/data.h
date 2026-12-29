#pragma once

#include "wwapi.h"

/* A DATA frame keeps its original size, sequence and warmup flag across
 * worker turns. Generate the next piece from its byte offset, so even a
 * maximum frame needs no allocation or reservation for the unsent suffix. */
typedef struct speedtest_data_s
{
    uint32_t offset;
    bool     warmup;
} speedtest_data_t;

static inline uint32_t speedtestSeed(uint32_t stream, uint64_t sequence, bool download)
{
    const uint32_t salt = download ? 0xA5A55A5AU : 0x5A5AA5A5U;
    return (uint32_t) sequence ^ (uint32_t) (sequence >> 32U) ^ (stream * 0x45D9F3BU) ^ salt;
}

static inline uint8_t speedtestPatternByte(uint32_t value)
{
    value ^= value >> 13U;
    value *= 0x85EBCA6BU;
    value ^= value >> 16U;
    return (uint8_t) value;
}

static inline void speedtestFillPattern(uint8_t *ptr, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; ++i)
        ptr[i] = speedtestPatternByte(seed + i);
}

static inline bool speedtestVerifyPattern(const uint8_t *ptr, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; ++i)
        if (ptr[i] != speedtestPatternByte(seed + i))
            return false;
    return true;
}

/* A validated TCP DATA header commits a body even when none of it has
 * arrived yet. Keep only the measurement and verification state. The
 * sender and receiver use independent cursors on a bidirectional test. */
typedef struct speedtest_receive_s
{
    uint64_t sequence;
    uint64_t timestamp_us;
    uint32_t payload_len;
    uint32_t seed;
    uint32_t offset;
    bool     warmup;
    bool     mismatch;
} speedtest_receive_t;

enum
{
    kSpeedTestVerifyChunk = 64U * 1024U
};

/* False means wait for another delivery or stop after a failed peek.
 * The caller counts a frame only on true, then clears the receive state. */
static inline bool speedtestReadData(speedtest_receive_t *data, stream_input_t *stream, bool verify)
{
    while (data->offset < data->payload_len)
    {
        size_t length = min(streamAvailable(stream), (size_t) (data->payload_len - data->offset));
        if (length == 0)
            return false;
        if (verify)
        {
            length               = min(length, (size_t) kSpeedTestVerifyChunk);
            const uint8_t *bytes = streamPeek(stream, length);
            if (bytes == NULL)
                return false;
            if (! speedtestVerifyPattern(bytes, (uint32_t) length, data->seed + data->offset))
                data->mismatch = true;
        }
        streamConsume(stream, length);
        data->offset += (uint32_t) length;
    }
    return true;
}

/* The validated HELLO or REPORT body fits the caller's fixed buffer.
 * Publish consumption before handling a control that can send or close. */
static inline bool speedtestReadControl(stream_input_t *stream, size_t header, size_t length, uint8_t *body)
{
    const size_t total = header + length;
    if (streamAvailable(stream) < total)
        return false;
    if (length != 0)
    {
        const uint8_t *bytes = streamPeek(stream, total);
        if (bytes == NULL)
            return false;
        memoryCopy(body, bytes + header, length);
    }
    streamConsume(stream, total);
    return true;
}

/* The task, its pacing timer and protocol feedback share one reservation.
 * While WW owns the retry, a competing ACK can revisit the producer but
 * cannot replace its wake. Check again on entry before allocating a piece. */
static inline bool speedtestMayProduce(tunnel_t *t, line_t *line, bool upstream, bool *scheduled)
{
    *scheduled = false;
    if (tunnelProduce(t, line, upstream) != kTunnelFlowProceed)
        return false;
    *scheduled = true;
    return true;
}

static inline sbuf_t *speedtestBuffer(line_t *line, uint32_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(line);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    return buf;
}

/* The caller fills the header only on the first piece. UDP frames always fit
 * in that piece. Returning to offset zero completes the logical frame. */
static inline sbuf_t *speedtestDataPiece(speedtest_data_t *data, line_t *line, uint32_t size, uint32_t header,
                                         bool verify, uint32_t seed)
{
    assert(data->offset < size);
    const uint32_t length = min(size - data->offset, (uint32_t) kTunnelPayloadHandoffBytes);
    sbuf_t        *buf    = speedtestBuffer(line, header + length);
    uint8_t       *body   = sbufGetMutablePtr(buf) + header;
    if (verify)
        speedtestFillPattern(body, length, seed + data->offset);
    else
        memoryZero(body, length);
    data->offset += length;
    if (data->offset == size)
        data->offset = 0;
    return buf;
}

static inline bool speedtestWaitForPace(uint64_t target_bandwidth_bps, uint64_t start_ms, uint64_t paced_bytes,
                                        uint64_t now_us, uint32_t *delay_ms_out)
{
    if (target_bandwidth_bps == 0)
        return false;

    const uint64_t start_us   = start_ms * 1000ULL;
    const uint64_t elapsed_us = (now_us > start_us) ? (now_us - start_us) : 0;
    uint64_t       expected_us;
    if (paced_bytes <= UINT64_MAX / 8000000ULL)
    {
        expected_us = (paced_bytes * 8000000ULL) / target_bandwidth_bps;
    }
    else
    {
        /* Long tests can exceed the integer product's range. Clamp before narrowing. */
        const long double scaled_us = (long double) paced_bytes * 8000000.0L / target_bandwidth_bps;
        expected_us                 = scaled_us >= 0x1p64L ? UINT64_MAX : (uint64_t) scaled_us;
    }

    if (expected_us <= elapsed_us)
        return false;

    /* The positive difference makes this ceiling nonzero without overflowing. */
    const uint64_t wait_ms = 1 + (expected_us - elapsed_us - 1) / 1000ULL;
    *delay_ms_out          = (uint32_t) min(wait_ms, (uint64_t) UINT32_MAX);
    return true;
}
