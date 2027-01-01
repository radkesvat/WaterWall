#include "RdpCommon/rdp_frame.h"

void rdpFrameParserInit(rdp_frame_parser_t *parser, uint32_t negotiated_max_body)
{
    memoryZero(parser, sizeof(*parser));
    parser->max_body = negotiated_max_body;
}

bool rdpFrameParserAtBoundary(const rdp_frame_parser_t *parser)
{
    return ! parser->failed && parser->header_have == 0 && parser->remaining == 0;
}

void rdpFrameWriteHeader(uint8_t out[kRdpFrameHeaderSize], uint8_t type, uint32_t body_length)
{
    out[0] = type;
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;
    out[4] = (uint8_t) (body_length >> 24);
    out[5] = (uint8_t) (body_length >> 16);
    out[6] = (uint8_t) (body_length >> 8);
    out[7] = (uint8_t) body_length;
}

static bool rdpFrameHeaderIsValid(rdp_frame_parser_t *parser)
{
    const uint8_t  type   = parser->header[0];
    const uint32_t length = ((uint32_t) parser->header[4] << 24) | ((uint32_t) parser->header[5] << 16) |
                            ((uint32_t) parser->header[6] << 8) | (uint32_t) parser->header[7];
    if (parser->header[1] != 0 || parser->header[2] != 0 || parser->header[3] != 0)
    {
        return false; /* flags and reserved are zero in version 1 */
    }
    if (type == kRdpFrameData)
    {
        if (length < 1 || length > parser->max_body)
        {
            return false;
        }
    }
    else if (type == kRdpFramePad)
    {
        const uint32_t cap = parser->max_body < kRdpMaxPadBody ? parser->max_body : kRdpMaxPadBody;
        if (length > cap)
        {
            return false;
        }
    }
    else
    {
        return false;
    }
    parser->type      = type;
    parser->remaining = length;
    return true;
}

rdp_frame_status_t rdpFrameParserNext(rdp_frame_parser_t *parser, const uint8_t *data, size_t length,
                                      size_t *consumed, const uint8_t **body, size_t *body_length)
{
    size_t used = 0;
    *consumed   = 0;
    *body       = NULL;
    *body_length = 0;
    if (parser->failed)
    {
        return kRdpFrameError;
    }

    while (used < length)
    {
        if (parser->remaining == 0)
        {
            /* header (re)assembly; a zero-length PAD completes right here */
            parser->header[parser->header_have++] = data[used++];
            if (parser->header_have < kRdpFrameHeaderSize)
            {
                continue;
            }
            parser->header_have = 0;
            if (! rdpFrameHeaderIsValid(parser))
            {
                parser->failed = true;
                *consumed      = used;
                return kRdpFrameError;
            }
            continue;
        }

        const size_t avail = length - used;
        const size_t take  = avail < parser->remaining ? avail : parser->remaining;
        if (parser->type == kRdpFrameData)
        {
            *body        = data + used;
            *body_length = take;
            parser->remaining -= (uint32_t) take;
            *consumed = used + take;
            return kRdpFrameBody;
        }
        parser->remaining -= (uint32_t) take; /* PAD: discard */
        used += take;
    }
    *consumed = used;
    return kRdpFrameNeedMore;
}
