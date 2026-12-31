#pragma once

#include "loggers/network_logger.h"
#include "wwapi.h"

enum
{
    kKeepAliveFrameLengthSize     = sizeof(uint32_t),
    kKeepAliveFrameTypeSize       = sizeof(uint8_t),
    kKeepAliveFramePrefixSize     = kKeepAliveFrameLengthSize + kKeepAliveFrameTypeSize,
    kKeepAliveMaxPayloadChunkSize = 1024U * 1024U,
    kKeepAliveMaxFrameBodyLength  = kKeepAliveMaxPayloadChunkSize + kKeepAliveFrameTypeSize,
    kKeepAliveFrameKindNormal     = 1,
    kKeepAliveFrameKindPing       = 2,
    kKeepAliveFrameKindPong       = 3
};

typedef struct keepalive_reader_s
{
    uint32_t remaining;
    uint8_t  kind;
} keepalive_reader_t;

static inline void keepaliveSendFrame(tunnel_t *t, line_t *line, sbuf_t *buf, uint8_t kind, bool upstream)
{
    const uint32_t length = sbufGetLength(buf);
    assert(length <= kKeepAliveMaxPayloadChunkSize);
    assert(t->node->required_padding_left >= kKeepAliveFramePrefixSize);
    /* Only the prefix needs to be resident, even for a private-pipe body. */
    buf                     = tunnelStreamEnsureHeadroom(lineGetBufferPool(line), buf, kKeepAliveFramePrefixSize);
    uint8_t *header         = sbufShiftLeft(buf, kKeepAliveFramePrefixSize);
    uint32_t network_length = htonl(length + kKeepAliveFrameTypeSize);
    sbufByteCopy(header, &network_length, sizeof(network_length));
    header[kKeepAliveFrameLengthSize] = kind;
    assert(tunnelStreamBufferFits(buf));
    if (upstream)
        tunnelNextUpstreamPayload(t, line, buf);
    else
        tunnelPrevDownstreamPayload(t, line, buf);
}

static inline void keepaliveSendControl(tunnel_t *t, line_t *line, uint8_t kind, bool upstream)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 0);
    keepaliveSendFrame(t, line, buf, kind, upstream);
}

static inline void keepaliveSendPayload(tunnel_t *t, line_t *line, input_t *input, bool upstream)
{
    if (! inputLength(input))
    {
        inputDrop(input);
        return;
    }
    buffer_pool_t *pool = lineGetBufferPool(line);
    sbuf_t        *buf  = inputTake(input);
    while (sbufGetLength(buf) > kKeepAliveMaxPayloadChunkSize)
    {
        const uint32_t bytes = kKeepAliveMaxPayloadChunkSize;
        sbuf_t        *frame = sbufIsSplice(buf) ? bufferpoolGetSpliceBuffer(pool) : NULL;
        frame                = sbufMoveRangeTo(pool, buf, frame, bytes, bytes, bufferpoolGetLargeBufferPadding(pool));
        keepaliveSendFrame(t, line, frame, kKeepAliveFrameKindNormal, upstream);
    }
    keepaliveSendFrame(t, line, buf, kKeepAliveFrameKindNormal, upstream);
}

/* Each step yields one available application chunk, one complete Ping or
 * one empty Pong. Skip unknown kinds and nonempty Pongs incrementally.
 * Zero means no more work in this delivery, including on failure. */
static inline uint8_t keepaliveRead(tunnel_t *t, line_t *line, keepalive_reader_t *reader, stream_input_t *stream,
                                    sbuf_t **body)
{
    while (streamAvailable(stream) != 0)
    {
        if (reader->remaining == 0)
        {
            if (streamAvailable(stream) < kKeepAliveFramePrefixSize)
                return 0;
            const uint8_t *header = streamPeek(stream, kKeepAliveFramePrefixSize);
            if (header == NULL)
                return 0;
            uint32_t network_length;
            sbufByteCopy(&network_length, header, sizeof(network_length));
            const uint32_t length = ntohl(network_length);
            if (length < kKeepAliveFrameTypeSize || length > kKeepAliveMaxFrameBodyLength)
            {
                LOGW("%s: closing connection: invalid frame body length "
                     "(body_bytes=%u, minimum_bytes=%u, protocol_limit_bytes=%u)",
                     t->node->type,
                     length,
                     (unsigned) kKeepAliveFrameTypeSize,
                     (unsigned) kKeepAliveMaxFrameBodyLength);
                tunnelFailLineWithCause(t, line, kLineFailureProtocol, 0);
                return 0;
            }
            reader->kind      = header[kKeepAliveFrameLengthSize];
            reader->remaining = length - kKeepAliveFrameTypeSize;
            streamConsume(stream, kKeepAliveFramePrefixSize);
            if (reader->remaining == 0)
            {
                if (reader->kind == kKeepAliveFrameKindPing || reader->kind == kKeepAliveFrameKindPong)
                    return reader->kind;
                continue;
            }
        }

        const size_t count = min(streamAvailable(stream), (size_t) reader->remaining);
        if (count == 0)
            return 0;
        if (reader->kind == kKeepAliveFrameKindNormal)
        {
            *body = streamTakeBytes(stream, count);
            if (*body == NULL)
                return 0;
            reader->remaining -= (uint32_t) count;
            return kKeepAliveFrameKindNormal;
        }
        streamConsume(stream, count);
        reader->remaining -= (uint32_t) count;
        if (reader->remaining == 0 && reader->kind == kKeepAliveFrameKindPing)
            return kKeepAliveFrameKindPing;
    }
    return 0;
}
