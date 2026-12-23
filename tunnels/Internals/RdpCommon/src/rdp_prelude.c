#include "RdpCommon/rdp_prelude.h"

static uint16_t rdpReadLe16(const uint8_t *p)
{
    return (uint16_t) ((uint16_t) p[0] | ((uint16_t) p[1] << 8));
}

static uint32_t rdpReadLe32(const uint8_t *p)
{
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static void rdpWriteLe16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t) (v & 0xFFU);
    p[1] = (uint8_t) (v >> 8);
}

static void rdpWriteLe32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v & 0xFFU);
    p[1] = (uint8_t) ((v >> 8) & 0xFFU);
    p[2] = (uint8_t) ((v >> 16) & 0xFFU);
    p[3] = (uint8_t) (v >> 24);
}

void rdpPreludeReaderInit(rdp_prelude_reader_t *reader, uint32_t max_unit)
{
    memoryZero(reader, sizeof(*reader));
    reader->max_unit = max_unit < kRdpMaxPreludeUnit ? max_unit : kRdpMaxPreludeUnit;
}

void rdpPreludeReaderDestroy(rdp_prelude_reader_t *reader)
{
    if (reader->unit != NULL)
    {
        memoryFree(reader->unit);
    }
    memoryZero(reader, sizeof(*reader));
}

rdp_prelude_status_t rdpPreludeReaderFeed(rdp_prelude_reader_t *reader, const uint8_t *data, size_t length,
                                          size_t *consumed)
{
    *consumed = 0;
    if (reader->failed)
    {
        return kRdpPreludeError;
    }

    size_t used = 0;

    /* Header phase: bytes accumulate in the fixed header array only. */
    while (reader->unit == NULL && used < length)
    {
        reader->header[reader->have++] = data[used++];
        if (reader->have < kRdpTpktHeaderSize)
        {
            continue;
        }

        const uint32_t declared = ((uint32_t) reader->header[2] << 8) | reader->header[3];
        if (reader->header[0] != 0x03U || reader->header[1] != 0x00U || declared < kRdpMinPreludeUnit ||
            declared > reader->max_unit)
        {
            reader->failed = true;
            *consumed      = used;
            return kRdpPreludeError;
        }
        reader->unit_length = declared;
        reader->unit        = memoryAllocate(declared);
        memoryCopy(reader->unit, reader->header, kRdpTpktHeaderSize);
    }

    if (reader->unit != NULL)
    {
        const size_t want = reader->unit_length - reader->have;
        const size_t take = (length - used) < want ? (length - used) : want;
        if (take > 0)
        {
            memoryCopy(reader->unit + reader->have, data + used, take);
            reader->have += (uint32_t) take;
            used += take;
        }
        *consumed = used;
        return reader->have == reader->unit_length ? kRdpPreludeComplete : kRdpPreludeNeedMore;
    }

    *consumed = used;
    return kRdpPreludeNeedMore;
}

uint8_t *rdpPreludeReaderTake(rdp_prelude_reader_t *reader, size_t *length)
{
    assert(reader->unit != NULL && reader->have == reader->unit_length);
    uint8_t       *unit     = reader->unit;
    const uint32_t max_unit = reader->max_unit;
    *length                 = reader->unit_length;
    memoryZero(reader, sizeof(*reader));
    reader->max_unit = max_unit;
    return unit;
}

static bool rdpCheckFixed(const uint8_t *unit, size_t length, uint8_t code)
{
    if (length < kRdpMinPreludeUnit || length > kRdpMaxPreludeUnit || unit[0] != 0x03U || unit[1] != 0x00U)
    {
        return false;
    }
    if ((((size_t) unit[2] << 8) | unit[3]) != length)
    {
        return false;
    }
    /* X.224 length indicator counts every byte after itself, and the TPKT header plus the indicator byte. */
    if ((size_t) unit[4] != length - kRdpTpktHeaderSize - 1U)
    {
        return false;
    }
    return unit[5] == code;
}

static bool rdpHasPrefix(const uint8_t *p, size_t n, const char *prefix)
{
    const size_t plen = stringLength(prefix);
    return n >= plen && memoryCompare(p, prefix, plen) == 0;
}

bool rdpParseConnectionRequest(const uint8_t *unit, size_t length, rdp_connection_request_t *out)
{
    memoryZero(out, sizeof(*out));
    if (! rdpCheckFixed(unit, length, 0xE0U))
    {
        return false;
    }

    const uint8_t *p = unit + kRdpMinPreludeUnit;
    size_t         n = length - kRdpMinPreludeUnit;

    if (rdpHasPrefix(p, n, "Cookie: mstshash=") || rdpHasPrefix(p, n, "msts="))
    {
        size_t i = 0;
        while (i + 1 < n && ! (p[i] == 0x0DU && p[i + 1] == 0x0AU))
        {
            ++i;
        }
        if (i + 1 >= n)
        {
            return false; /* unterminated cookie / routing token */
        }
        out->has_cookie = true;
        p += i + 2;
        n -= i + 2;
    }

    if (n == 0)
    {
        return true; /* legacy request without negotiation: PROTOCOL_RDP */
    }

    if (n < kRdpNegBlockSize || p[0] != kRdpNegTypeRequest || rdpReadLe16(p + 2) != kRdpNegBlockSize)
    {
        return false;
    }
    out->has_neg_request      = true;
    out->neg_flags            = p[1];
    out->requested_protocols  = rdpReadLe32(p + 4);
    p += kRdpNegBlockSize;
    n -= kRdpNegBlockSize;

    if ((out->neg_flags & kRdpNegFlagCorrelationInfoPresent) != 0)
    {
        if (n != kRdpCorrelationSize || p[0] != 0x06U || p[1] != 0x00U || rdpReadLe16(p + 2) != kRdpCorrelationSize)
        {
            return false;
        }
        out->has_correlation_info = true;
        n                         = 0;
    }
    return n == 0;
}

bool rdpParseConnectionConfirm(const uint8_t *unit, size_t length, rdp_connection_confirm_t *out)
{
    memoryZero(out, sizeof(*out));
    if (! rdpCheckFixed(unit, length, 0xD0U))
    {
        return false;
    }

    const uint8_t *p = unit + kRdpMinPreludeUnit;
    const size_t   n = length - kRdpMinPreludeUnit;
    if (n == 0)
    {
        return true;
    }
    if (n != kRdpNegBlockSize || rdpReadLe16(p + 2) != kRdpNegBlockSize)
    {
        return false;
    }
    if (p[0] == kRdpNegTypeResponse)
    {
        out->has_neg_block     = true;
        out->flags             = p[1];
        out->selected_protocol = rdpReadLe32(p + 4);
        return true;
    }
    if (p[0] == kRdpNegTypeFailure)
    {
        out->has_neg_block = true;
        out->is_failure    = true;
        out->flags         = p[1];
        out->failure_code  = rdpReadLe32(p + 4);
        return true;
    }
    return false;
}

uint32_t rdpSelectStandaloneProtocol(uint32_t requested_protocols)
{
    if ((requested_protocols & kRdpProtocolHybridEx) != 0)
    {
        return kRdpProtocolHybridEx;
    }
    if ((requested_protocols & kRdpProtocolHybrid) != 0)
    {
        return kRdpProtocolHybrid;
    }
    return 0;
}

bool rdpProtocolIsIntercepted(uint32_t selected_protocol)
{
    return selected_protocol == kRdpProtocolHybrid || selected_protocol == kRdpProtocolHybridEx;
}

static size_t rdpBuildFixed(uint8_t out[kRdpConnectionConfirmSize], uint8_t code, uint8_t neg_type, uint32_t value)
{
    out[0] = 0x03;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = kRdpConnectionConfirmSize;
    out[4] = kRdpConnectionConfirmSize - kRdpTpktHeaderSize - 1; /* 0x0e */
    out[5] = code;
    out[6] = 0x00;
    out[7] = 0x00;
    out[8] = 0x00;
    out[9] = 0x00;
    out[10] = 0x00;
    out[11] = neg_type;
    out[12] = 0x00;
    rdpWriteLe16(out + 13, kRdpNegBlockSize);
    rdpWriteLe32(out + 15, value);
    return kRdpConnectionConfirmSize;
}

size_t rdpBuildConnectionRequest(uint8_t out[kRdpConnectionConfirmSize], uint32_t requested_protocols)
{
    return rdpBuildFixed(out, 0xE0U, kRdpNegTypeRequest, requested_protocols);
}

size_t rdpBuildConnectionConfirmSelect(uint8_t out[kRdpConnectionConfirmSize], uint32_t selected_protocol)
{
    return rdpBuildFixed(out, 0xD0U, kRdpNegTypeResponse, selected_protocol);
}

size_t rdpBuildConnectionConfirmFailure(uint8_t out[kRdpConnectionConfirmSize], uint32_t failure_code)
{
    return rdpBuildFixed(out, 0xD0U, kRdpNegTypeFailure, failure_code);
}
