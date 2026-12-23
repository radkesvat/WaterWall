#pragma once

#include "wwapi.h"

/*
 * Private DATA/PAD framing. TCP and TLS boundaries carry no
 * meaning here; the parser accepts arbitrary splits and never needs a whole
 * frame in memory: DATA bodies are streamed out in pieces.
 */

enum
{
    kRdpFrameHeaderSize = 8,
    kRdpFrameData       = 1,
    kRdpFramePad        = 2,
    kRdpMaxPadBody      = 4096
};

typedef enum rdp_frame_status_e
{
    kRdpFrameNeedMore = 0, /* all input consumed, nothing to deliver */
    kRdpFrameBody     = 1, /* a DATA body slice is available */
    kRdpFrameError    = -1 /* terminal protocol violation */
} rdp_frame_status_t;

typedef struct rdp_frame_parser_s
{
    uint8_t  header[kRdpFrameHeaderSize];
    uint8_t  header_have;
    uint8_t  type;
    uint32_t remaining; /* body bytes still to arrive for the current frame */
    uint32_t max_body;
    bool     failed;
} rdp_frame_parser_t;

void rdpFrameParserInit(rdp_frame_parser_t *parser, uint32_t negotiated_max_body);

/* Advances through data. *consumed reports bytes used. On kRdpFrameBody,
 * [*body, *body+*body_length) points into data. Call again with the rest. */
rdp_frame_status_t rdpFrameParserNext(rdp_frame_parser_t *parser, const uint8_t *data, size_t length,
                                      size_t *consumed, const uint8_t **body, size_t *body_length);

/* True only between frames: a terminal EOF anywhere else is a truncated frame. */
bool rdpFrameParserAtBoundary(const rdp_frame_parser_t *parser);

void rdpFrameWriteHeader(uint8_t out[kRdpFrameHeaderSize], uint8_t type, uint32_t body_length);
