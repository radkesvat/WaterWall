#include "structure.h"

uint32_t streamfragmenterTlsNeed(const streamfragmenter_tls_parser_t *parser)
{
    assert(parser != NULL);
    if (parser->record_header_used < 5)
        return 5 - parser->record_header_used;
    if (parser->handshake_header_used < 4)
        return min((uint32_t) parser->record_remaining, 4U - parser->handshake_header_used);
    return min((uint32_t) parser->record_remaining, parser->handshake_total - parser->handshake_seen);
}

streamfragmenter_tls_result_t streamfragmenterTlsFeed(streamfragmenter_tls_parser_t *parser, const uint8_t *bytes,
                                                      uint32_t length)
{
    assert(parser != NULL && bytes != NULL && length > 0 && length <= streamfragmenterTlsNeed(parser));
    if (parser->record_header_used < 5)
    {
        for (uint32_t i = 0; i < length; ++i)
        {
            const uint8_t byte = bytes[i];
            switch (parser->record_header_used)
            {
            case 0:
                if (byte != 22)
                    return kStreamFragmenterTlsPassUnchanged;
                break;
            case 1:
                if (byte != 3)
                    return kStreamFragmenterTlsPassUnchanged;
                break;
            case 2:
                if (byte < 1 || byte > 3)
                    return kStreamFragmenterTlsPassUnchanged;
                break;
            default:
                break;
            }
            parser->record_header[parser->record_header_used++] = byte;
        }
        if (parser->record_header_used == 5)
        {
            const uint32_t payload = ((uint32_t) parser->record_header[3] << 8) | parser->record_header[4];
            if (payload == 0 || payload > 16384)
                return kStreamFragmenterTlsPassUnchanged;
            parser->record_remaining = (uint16_t) payload;
        }
        return kStreamFragmenterTlsIncomplete;
    }

    parser->record_remaining -= (uint16_t) length;
    if (parser->handshake_header_used < 4)
    {
        for (uint32_t i = 0; i < length; ++i)
        {
            if (parser->handshake_header_used == 0 && bytes[i] != 1)
                return kStreamFragmenterTlsPassUnchanged;
            parser->handshake_header[parser->handshake_header_used++] = bytes[i];
        }
        parser->handshake_seen += length;
        if (parser->record_remaining == 0)
            parser->record_header_used = 0;
        if (parser->handshake_header_used == 4)
        {
            const uint32_t body = ((uint32_t) parser->handshake_header[1] << 16) |
                                  ((uint32_t) parser->handshake_header[2] << 8) | parser->handshake_header[3];
            if (body < 41 || body > kStreamFragmenterMaxHello - 4)
                return kStreamFragmenterTlsPassUnchanged;
            parser->handshake_total = body + 4;
            return kStreamFragmenterTlsHeaderReady;
        }
        return kStreamFragmenterTlsIncomplete;
    }

    parser->handshake_seen += length;
    if (parser->handshake_seen == parser->handshake_total)
        return parser->record_remaining == 0 ? kStreamFragmenterTlsComplete : kStreamFragmenterTlsPassUnchanged;
    if (parser->record_remaining == 0)
        parser->record_header_used = 0;
    return kStreamFragmenterTlsIncomplete;
}

static uint32_t nextSelectedCut(uint64_t selected, const streamfragmenter_tstate_t *settings, uint8_t *index)
{
    while (*index < settings->cut_count && (selected & (UINT64_C(1) << *index)) == 0)
        ++*index;
    return *index < settings->cut_count ? settings->cuts[*index].offset : UINT32_MAX;
}

/* Plan only after validating the complete initial handshake. The wire
 * offsets refer to the unmodified WW cursor, excluding inserted headers. */
void streamfragmenterTlsPlan(const uint8_t *wire, size_t length, uint64_t selected_cuts,
                             const streamfragmenter_tstate_t *settings, streamfragmenter_boundary_t *boundaries)
{
    assert(length <= kStreamFragmenterMaxWire && selected_cuts);
    uint32_t position = 0, handshake = 0;
    uint8_t  index = 0;
    uint32_t cut   = nextSelectedCut(selected_cuts, settings, &index);
    while (position < length && index < settings->cut_count)
    {
        assert(length - position >= 6);
        const uint32_t body = ((uint32_t) wire[position + 3] << 8) | wire[position + 4];
        assert(body > 0 && body <= 16384 && body <= length - position - 5);
        while (cut <= handshake + body)
        {
            assert(cut > handshake);
            const uint32_t left = cut - handshake;
            boundaries[index]   = (streamfragmenter_boundary_t) {
                  .offset  = position + 5 + left,
                  .left    = (uint16_t) left,
                  .right   = (uint16_t) (body - left),
                  .version = wire[position + 2],
            };
            ++index;
            cut = nextSelectedCut(selected_cuts, settings, &index);
        }
        position += 5 + body;
        handshake += body;
    }
    assert(index == settings->cut_count);
}

/* Generate one output after the writer grants this slice. Complete records
 * in the middle retain their original framing. A cut inside a record shortens
 * its last header and gives the following slice a continuation header. */
void streamfragmenterTlsSlice(sbuf_t *output, const uint8_t *wire, uint32_t length,
                              const streamfragmenter_boundary_t *previous, const streamfragmenter_boundary_t *next)
{
    if (previous && previous->right)
    {
        const uint32_t body      = min((uint32_t) previous->right, length);
        const uint8_t  header[5] = {22, 3, previous->version, (uint8_t) (body >> 8), (uint8_t) body};
        sbufAppendBytesInPlace(output, header, sizeof(header));
    }
    uint8_t *payload = sbufAppendSpaceInPlace(output, length);
    memoryCopy(payload, wire, length);
    if (next && next->right && next->left < length)
    {
        assert(length >= next->left + 5U);
        uint8_t *encoded = payload + length - next->left - 2;
        encoded[0]       = (uint8_t) (next->left >> 8);
        encoded[1]       = (uint8_t) next->left;
    }
}
