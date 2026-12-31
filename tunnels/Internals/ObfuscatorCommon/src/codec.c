#include "ObfuscatorCommon/codec.h"

static uint32_t obfuscatorGetSkipLength(const sbuf_t *buf, uint32_t skip)
{
    if (skip == kObfuscatorSkipNone)
    {
        return 0;
    }

    uint32_t packet_length = sbufGetLength(buf);

    if (packet_length < sizeof(struct ip_hdr))
    {
        return 0;
    }

    const struct ip_hdr *ipheader = (const struct ip_hdr *) sbufGetRawPtr(buf);

    if (IPH_V(ipheader) != 4)
    {
        return 0;
    }

    uint32_t ip_header_length = ((uint32_t) IPH_HL(ipheader)) * 4U;

    if (ip_header_length < IP_HLEN || packet_length < ip_header_length)
    {
        return 0;
    }

    if (skip == kObfuscatorSkipIpv4)
    {
        return ip_header_length;
    }

    if (IPH_PROTO(ipheader) == IPPROTO_TCP)
    {
        if (packet_length < ip_header_length + sizeof(struct tcp_hdr))
        {
            return ip_header_length;
        }

        const struct tcp_hdr *tcp_header        = (const struct tcp_hdr *) (sbufGetRawPtr(buf) + ip_header_length);
        uint32_t        tcp_header_length = TCPH_HDRLEN_BYTES(tcp_header);

        if (tcp_header_length < sizeof(struct tcp_hdr) || packet_length < ip_header_length + tcp_header_length)
        {
            return ip_header_length;
        }

        return ip_header_length + tcp_header_length;
    }

    if (IPH_PROTO(ipheader) == IPPROTO_UDP)
    {
        if (packet_length < ip_header_length + UDP_HLEN)
        {
            return ip_header_length;
        }

        return ip_header_length + UDP_HLEN;
    }

    return ip_header_length;
}

void obfuscatorApplyXor(sbuf_t *buf, uint32_t skip, uint8_t key)
{
    assert(! sbufIsSplice(buf));
    const uint32_t length      = sbufGetLength(buf);
    const uint32_t skip_length = obfuscatorGetSkipLength(buf, skip);
    if (skip_length < length)
        obfuscatorXorByte(sbufGetMutablePtr(buf) + skip_length, length - skip_length, key);
}

static void writeHeader(sbuf_t *buf, uint32_t length)
{
    uint8_t *header = sbufGetMutablePtr(buf);
    header[0]       = 23;
    header[1]       = 3;
    header[2]       = 3;
    header[3]       = (uint8_t) (length >> 8);
    header[4]       = (uint8_t) length;
}

sbuf_t *obfuscatorWrapRecord(buffer_pool_t *pool, sbuf_t *buf)
{
    assert(! sbufIsSplice(buf));
    const uint32_t length = sbufGetLength(buf);
    if (length > UINT16_MAX)
    {
        bufferpoolReuseBuffer(pool, buf);
        return NULL;
    }
    buf = sbufEnsureHeadroom(pool, buf, kObfuscatorTlsRecordHeaderSize);
    sbufShiftLeft(buf, kObfuscatorTlsRecordHeaderSize);
    writeHeader(buf, length);
    return buf;
}

bool obfuscatorStripRecord(sbuf_t *buf)
{
    assert(! sbufIsSplice(buf));
    if (sbufGetLength(buf) < kObfuscatorTlsRecordHeaderSize)
        return false;
    const uint8_t *header = sbufGetRawPtr(buf);
    const uint32_t length = ((uint32_t) header[3] << 8) | header[4];
    if (header[0] != 23 || header[1] != 3 || header[2] != 3 ||
        length != sbufGetLength(buf) - kObfuscatorTlsRecordHeaderSize)
        return false;
    sbufShiftRight(buf, kObfuscatorTlsRecordHeaderSize);
    return true;
}

sbuf_t *obfuscatorTakeEncodedBatch(buffer_pool_t *pool, sbuf_t **source, uint32_t skip, uint8_t key)
{
    sbuf_t *buf = *source;
    assert(! sbufIsSplice(buf));
    const uint32_t length = sbufGetLength(buf);
    if (length <= UINT16_MAX && sbufGetHeadroom(buf) >= kObfuscatorTlsRecordHeaderSize && tunnelStreamBufferFits(buf))
    {
        *source = NULL;
        obfuscatorApplyXor(buf, skip, key);
        sbufShiftLeft(buf, kObfuscatorTlsRecordHeaderSize);
        writeHeader(buf, length);
        return buf;
    }

    /* Include a short final record if it fits. Otherwise emit only full
     * records so batching never moves an XOR skip boundary. */
    static_assert((unsigned) kObfuscatorMaxRecordBytes <= kTunnelPayloadHandoffBytes, "one record must fit a handoff");
    uint32_t records = length ? 1U + (length - 1U) / UINT16_MAX : 1U;
    uint64_t total   = (uint64_t) length + kObfuscatorTlsRecordHeaderSize * records;
    if (total > kTunnelPayloadHandoffBytes)
    {
        records = kTunnelPayloadHandoffBytes / kObfuscatorMaxRecordBytes;
        total   = records * kObfuscatorMaxRecordBytes;
    }
    sbuf_t        *out   = tunnelStreamBuffer(pool, (size_t) total, bufferpoolGetLargeBufferPadding(pool));
    uint8_t *const start = sbufGetMutablePtr(out);
    for (uint32_t record = 0; record < records; ++record)
    {
        const uint32_t n = min(sbufGetLength(buf), UINT16_MAX);
        writeHeader(out, n);
        out->data += kObfuscatorTlsRecordHeaderSize;
        sbufSetLength(out, 0);
        sbufMoveTo(out, buf, n);
        obfuscatorApplyXor(out, skip, key);
        out->data += n;
    }
    out->data = start;
    sbufSetLength(out, (size_t) total);
    if (! sbufGetLength(buf))
    {
        bufferpoolReuseBuffer(pool, buf);
        *source = NULL;
    }
    return out;
}

obfuscator_decode_result_t obfuscatorDecodeStream(buffer_pool_t *pool, stream_input_t *stream, uint32_t skip,
                                                  uint8_t key, sbuf_t **out)
{
    *out                             = NULL;
    obfuscator_decode_result_t error = kObfuscatorDecodeFailed;
    while (streamAvailable(stream) >= kObfuscatorTlsRecordHeaderSize)
    {
        const uint8_t *header = streamPeek(stream, kObfuscatorTlsRecordHeaderSize);
        if (! header)
            goto fail;
        if (header[0] != 23 || header[1] != 3 || header[2] != 3)
        {
            error = kObfuscatorDecodeInvalid;
            goto fail;
        }
        const uint32_t length = ((uint32_t) header[3] << 8) | header[4];
        if (streamAvailable(stream) < length + kObfuscatorTlsRecordHeaderSize)
            break;
        if (*out && length > kTunnelPayloadHandoffBytes - sbufGetLength(*out))
            break;
        if (! *out)
        {
            const size_t capacity = min(streamAvailable(stream), (size_t) kTunnelPayloadHandoffBytes);
            *out                  = tunnelStreamBuffer(pool, capacity, bufferpoolGetLargeBufferPadding(pool));
        }
        if (length == 0)
        {
            streamConsume(stream, kObfuscatorTlsRecordHeaderSize);
            continue;
        }

        sbuf_t *record = streamTakeBytes(stream, length + kObfuscatorTlsRecordHeaderSize);
        if (! record)
            goto fail;
        sbufShiftRight(record, kObfuscatorTlsRecordHeaderSize);
        obfuscatorApplyXor(record, skip, key);
        sbufMoveTo(*out, record, length);
        bufferpoolReuseBuffer(pool, record);
    }
    return *out ? kObfuscatorDecodeReady : kObfuscatorDecodeIncomplete;

fail:
    if (*out)
    {
        bufferpoolReuseBuffer(pool, *out);
        *out = NULL;
    }
    return error;
}
