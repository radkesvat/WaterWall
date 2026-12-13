#include "KcpCommon/session.h"

static uint32_t read32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24U) | ((uint32_t) p[1] << 16U) | ((uint32_t) p[2] << 8U) | p[3];
}

static void write32(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t) (n >> 24U);
    p[1] = (uint8_t) (n >> 16U);
    p[2] = (uint8_t) (n >> 8U);
    p[3] = (uint8_t) n;
}

bool kcpNonceIsZero(const uint8_t nonce[kKcpNonceSize])
{
    uint8_t value = 0;
    for (size_t i = 0; i < kKcpNonceSize; ++i)
    {
        value |= nonce[i];
    }
    return value == 0;
}

void kcpNonceGenerate(uint8_t nonce[kKcpNonceSize])
{
    do
    {
        getRandomBytes(nonce, kKcpNonceSize);
    } while (kcpNonceIsZero(nonce));
}

uint64_t kcpDeadline(uint64_t start, uint32_t interval)
{
    return start > UINT64_MAX - interval ? UINT64_MAX : start + interval;
}

sbuf_t *kcpCompactWireInput(buffer_pool_t *pool, sbuf_t *packet)
{
    /* A direct peer can return a whole flight before the current handoff unwinds.
     * Share the charge above the byte limit across that flight. A 4097-byte
     * datagram would otherwise retain an entire 32 or 64 KiB pool allocation. */
    const size_t slack = (kKcpInputChargeLimit - kKcpInputByteLimit) / kKcpDefaultMaxDatagrams;
    const size_t size  = sbufGetLength(packet);
    if (size < kKcpEnvelopeSize || size > kKcpEnvelopeSize + kKcpMaximumPacketSize + kKcpFecOuterHeaderSize ||
        sbufGetAllocationCharge(packet) <= size + slack)
        return packet;

    /* The decoder consumes these ordinary bytes locally, without a prepend. */
    sbuf_t *compact = sbufCreate(size);
    sbufAppendBytesInPlace(compact, sbufGetRawPtr(packet), size);
    bufferpoolReuseBuffer(pool, packet);
    return compact;
}

bool kcpSettingsDecode(const uint8_t *body, size_t size, kcp_settings_t *settings)
{
    if (body == NULL || size != kKcpSettingsSize || body[6] != 0 || body[7] != 0)
    {
        return false;
    }
    kcp_settings_t s = {.close_ms = read32(body), .data_shards = body[4], .parity_shards = body[5]};
    if (s.close_ms == 0 || s.close_ms > INT_MAX || (s.data_shards == 0) != (s.parity_shards == 0) ||
        (unsigned) s.data_shards + s.parity_shards > 255U)
    {
        return false;
    }
    *settings = s;
    return true;
}

void kcpSettingsEncode(uint8_t body[kKcpSettingsSize], const kcp_settings_t *settings)
{
    write32(body, settings->close_ms);
    body[4] = settings->data_shards;
    body[5] = settings->parity_shards;
    body[6] = body[7] = 0;
}

bool kcpSettingsEqual(const kcp_settings_t *a, const kcp_settings_t *b)
{
    return a->close_ms == b->close_ms && a->data_shards == b->data_shards && a->parity_shards == b->parity_shards;
}

bool kcpWireDecode(const uint8_t *packet, size_t size, kcp_wire_t *wire)
{
    if (packet == NULL || size < kKcpEnvelopeSize || size - kKcpEnvelopeSize > UINT16_MAX ||
        read32(packet) != kKcpWireMagic || packet[4] < kKcpHello || packet[4] > kKcpWireFec || packet[5] != 0 ||
        (((size_t) packet[6] << 8U) | packet[7]) != size - kKcpEnvelopeSize)
    {
        return false;
    }
    *wire = (kcp_wire_t) {.kind = packet[4], .body = packet + kKcpEnvelopeSize, .body_len = size - kKcpEnvelopeSize};
    memoryCopy(wire->client_nonce, packet + 8, kKcpNonceSize);
    memoryCopy(wire->server_nonce, packet + 24, kKcpNonceSize);
    if (kcpNonceIsZero(wire->client_nonce) ||
        (wire->kind == kKcpHello ? ! kcpNonceIsZero(wire->server_nonce) : kcpNonceIsZero(wire->server_nonce)))
    {
        return false;
    }
    if (wire->kind <= kKcpReady)
    {
        kcp_settings_t settings;
        return kcpSettingsDecode(wire->body, wire->body_len, &settings);
    }
    return wire->body_len > 0;
}

bool kcpWireEncode(uint8_t *packet, size_t capacity, uint8_t kind, const uint8_t client[kKcpNonceSize],
                   const uint8_t server[kKcpNonceSize], const uint8_t *body, size_t body_len)
{
    if (body_len > UINT16_MAX || capacity < body_len + kKcpEnvelopeSize)
    {
        return false;
    }
    uint8_t *p = packet;
    write32(p, kKcpWireMagic);
    p[4] = kind;
    p[5] = 0;
    p[6] = (uint8_t) (body_len >> 8U);
    p[7] = (uint8_t) body_len;
    memoryCopy(p + 8, client, kKcpNonceSize);
    memoryCopy(p + 24, server, kKcpNonceSize);
    if (body_len != 0)
    {
        memoryCopyLarge(p + kKcpEnvelopeSize, body, body_len);
    }
    return true;
}

sbuf_t *kcpWireCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                      const uint8_t server[kKcpNonceSize], const uint8_t *body, size_t body_len)
{
    if (body_len > UINT16_MAX)
    {
        return NULL;
    }
    const size_t size = body_len + kKcpEnvelopeSize;
    sbuf_t      *buf  = bufferpoolTryGetBestFit(pool, size, 0);
    if (buf == NULL)
    {
        return NULL;
    }
    sbufSetLength(buf, size);
    const bool encoded = kcpWireEncode(sbufGetMutablePtr(buf), size, kind, client, server, body, body_len);
    assert(encoded);
    discard encoded;
    return buf;
}

sbuf_t *kcpControlCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                         const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings)
{
    uint8_t body[kKcpSettingsSize];
    kcpSettingsEncode(body, settings);
    return kcpWireCreate(pool, kind, client, server, body, sizeof(body));
}
