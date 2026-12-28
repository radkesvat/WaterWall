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
                tunnelFailLine(t, line);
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
