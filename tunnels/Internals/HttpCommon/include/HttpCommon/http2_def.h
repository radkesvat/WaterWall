#pragma once

#include "wendian.h"

#define HTTP2_MAGIC       "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define HTTP2_MAGIC_LEN   (sizeof(HTTP2_MAGIC) - 1)
#define HTTP2_FRAME_HDLEN 9

typedef enum
{
    kHttP2Data         = 0,
    kHttP2Headers      = 0x01,
    kHttP2Priority     = 0x02,
    kHttP2RstStream    = 0x03,
    kHttP2Settings     = 0x04,
    kHttP2PushPromise  = 0x05,
    kHttP2Ping         = 0x06,
    kHttP2Goaway       = 0x07,
    kHttP2WindowUpdate = 0x08,
    kHttP2Continuation = 0x09,
    kHttP2Altsvc       = 0x0a,
    kHttP2Origin       = 0x0c
} http2_frame_type;

typedef enum
{
    kHttP2FlagNone       = 0,
    kHttP2FlagEndStream  = 0x01,
    kHttP2FlagEndHeaders = 0x04,
    kHttP2FlagPadded     = 0x08,
    kHttP2FlagPriority   = 0x20
} http2_flag;

typedef struct
{
    unsigned int     length;
    http2_frame_type type;
    http2_flag       flags;
    unsigned int     stream_id;
} http2_frame_hd;

static inline void http2FrameHdPack(const http2_frame_hd *hd, uint8_t *buf)
{
    PUT_BE24(buf, hd->length);
    buf[3] = (uint8_t) hd->type;
    buf[4] = (uint8_t) hd->flags;
    PUT_BE32(buf + 5, hd->stream_id);
}

static inline void http2FrameHdUnpack(const uint8_t *buf, http2_frame_hd *hd)
{
    hd->length    = GET_BE24(buf);
    hd->type      = (http2_frame_type) buf[3];
    hd->flags     = (http2_flag) buf[4];
    hd->stream_id = GET_BE32(buf + 5);
}
