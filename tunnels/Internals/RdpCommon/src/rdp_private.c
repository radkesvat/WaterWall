#include "RdpCommon/rdp_private.h"

static const char kRdpMagic[8]          = {'W', 'W', 'R', 'D', 'P', '0', '0', '1'};
static const char kRdpLabelClient[]     = "WaterWall-RDP client-auth v1";
static const char kRdpLabelServer[]     = "WaterWall-RDP server-accept v1";

enum
{
    kRdpClientAuthPadOffset   = 52, /* token offset of the 2-byte padding length */
    kRdpServerAcceptPadOffset = 84,
    kRdpTokenFixedHeader      = 12, /* magic, type, version, flags */
    kRdpMaxTokenSize          = kRdpServerAcceptTokenBase + kRdpMaxHandshakePadding
};

static void rdpPutBe32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t rdpGetBe32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static void rdpPutBe16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static uint16_t rdpGetBe16(const uint8_t *p)
{
    return (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
}

/* ---- hashing ------------------------------------------------------------------ */

bool rdpSha256(rdp_digest_t *out, const uint8_t *data, size_t length)
{
    sha256_hash_t hash;
    if (wCryptoSHA256(&hash, data, length) != kWCryptoOk)
    {
        return false;
    }
    memoryCopy(out->bytes, hash.bytes, kRdpDigestSize);
    return true;
}

bool rdpHmacSha256(uint8_t out[kRdpDigestSize], const uint8_t *key, size_t key_length, const uint8_t *message,
                   size_t message_length)
{
    enum
    {
        kBlock = 64
    };
    uint8_t k0[kBlock];
    memoryZero(k0, sizeof(k0));
    if (key_length > kBlock)
    {
        rdp_digest_t kd;
        if (! rdpSha256(&kd, key, key_length))
        {
            return false;
        }
        memoryCopy(k0, kd.bytes, kRdpDigestSize);
    }
    else if (key_length > 0)
    {
        memoryCopy(k0, key, key_length);
    }

    /* inner = (K ^ ipad) || message, outer = (K ^ opad) || H(inner) */
    uint8_t *inner = memoryAllocate(kBlock + message_length);
    for (size_t i = 0; i < kBlock; ++i)
    {
        inner[i] = k0[i] ^ 0x36U;
    }
    if (message_length > 0)
    {
        memoryCopy(inner + kBlock, message, message_length);
    }
    rdp_digest_t ih;
    const bool   ok_inner = rdpSha256(&ih, inner, kBlock + message_length);
    wCryptoZero(inner, kBlock + message_length);
    memoryFree(inner);

    bool ok = false;
    if (ok_inner)
    {
        uint8_t outer[kBlock + kRdpDigestSize];
        for (size_t i = 0; i < kBlock; ++i)
        {
            outer[i] = k0[i] ^ 0x5CU;
        }
        memoryCopy(outer + kBlock, ih.bytes, kRdpDigestSize);
        rdp_digest_t oh;
        ok = rdpSha256(&oh, outer, sizeof(outer));
        if (ok)
        {
            memoryCopy(out, oh.bytes, kRdpDigestSize);
        }
        wCryptoZero(outer, sizeof(outer));
        wCryptoZero(&oh, sizeof(oh));
    }
    wCryptoZero(k0, sizeof(k0));
    wCryptoZero(&ih, sizeof(ih));
    return ok;
}

bool rdpPreludeHash(rdp_digest_t *out, const uint8_t *cr, size_t cr_length, const uint8_t *cc, size_t cc_length)
{
    if (cr_length > UINT32_MAX || cc_length > UINT32_MAX)
    {
        return false;
    }
    const size_t total = 4 + cr_length + 4 + cc_length;
    uint8_t     *buf   = memoryAllocate(total);
    rdpPutBe32(buf, (uint32_t) cr_length);
    memoryCopy(buf + 4, cr, cr_length);
    rdpPutBe32(buf + 4 + cr_length, (uint32_t) cc_length);
    memoryCopy(buf + 8 + cr_length, cc, cc_length);
    const bool ok = rdpSha256(out, buf, total);
    memoryFree(buf);
    return ok;
}

/* proof = HMAC(PSK, label || 0x00 || E || P || U32BE(len(M0)) || M0) */
static bool rdpComputeProof(uint8_t proof[kRdpProofSize], const char *label, size_t label_length,
                            const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                            const rdp_digest_t *prelude_hash, const uint8_t *m0, size_t m0_length)
{
    const size_t total = label_length + 1 + kRdpExporterSize + kRdpDigestSize + 4 + m0_length;
    uint8_t     *msg   = memoryAllocate(total);
    size_t       at    = 0;
    memoryCopy(msg + at, label, label_length);
    at += label_length;
    msg[at++] = 0x00;
    memoryCopy(msg + at, exporter, kRdpExporterSize);
    at += kRdpExporterSize;
    memoryCopy(msg + at, prelude_hash->bytes, kRdpDigestSize);
    at += kRdpDigestSize;
    rdpPutBe32(msg + at, (uint32_t) m0_length);
    at += 4;
    memoryCopy(msg + at, m0, m0_length);
    at += m0_length;
    assert(at == total);
    const bool ok = rdpHmacSha256(proof, psk, kRdpPskSize, msg, total);
    wCryptoZero(msg, total);
    memoryFree(msg);
    return ok;
}

/* ---- DER ---------------------------------------------------------------------- */

typedef enum rdp_der_len_e
{
    kDerLenNeed,
    kDerLenBad,
    kDerLenOk
} rdp_der_len_t;

/* Canonical definite length: shortest form only, at most two length octets. */
static rdp_der_len_t rdpDerReadLength(const uint8_t *p, size_t available, size_t *value, size_t *width)
{
    if (available < 1)
    {
        return kDerLenNeed;
    }
    const uint8_t first = p[0];
    if (first < 0x80U)
    {
        *value = first;
        *width = 1;
        return kDerLenOk;
    }
    if (first == 0x81U)
    {
        if (available < 2)
        {
            return kDerLenNeed;
        }
        if (p[1] < 0x80U)
        {
            return kDerLenBad;
        }
        *value = p[1];
        *width = 2;
        return kDerLenOk;
    }
    if (first == 0x82U)
    {
        if (available < 3)
        {
            return kDerLenNeed;
        }
        const size_t v = ((size_t) p[1] << 8) | p[2];
        if (v < 0x100U)
        {
            return kDerLenBad;
        }
        *value = v;
        *width = 3;
        return kDerLenOk;
    }
    return kDerLenBad; /* indefinite (0x80), longer forms, reserved */
}

static size_t rdpDerLengthWidth(size_t value)
{
    return value < 0x80U ? 1 : (value < 0x100U ? 2 : 3);
}

static size_t rdpDerWriteLength(uint8_t *out, size_t value)
{
    if (value < 0x80U)
    {
        out[0] = (uint8_t) value;
        return 1;
    }
    if (value < 0x100U)
    {
        out[0] = 0x81;
        out[1] = (uint8_t) value;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (uint8_t) (value >> 8);
    out[2] = (uint8_t) value;
    return 3;
}

/* The four wrappers below the outer SEQUENCE, innermost first:
 *   OCTET STRING(token) in [0], in SEQUENCE, in SEQUENCE OF, in [1]. */
size_t rdpEnvelopeSize(size_t token_length)
{
    const size_t l6 = token_length;                       /* OCTET STRING content */
    const size_t l5 = 1 + rdpDerLengthWidth(l6) + l6;     /* [0] content */
    const size_t l4 = 1 + rdpDerLengthWidth(l5) + l5;     /* inner SEQUENCE content */
    const size_t l3 = 1 + rdpDerLengthWidth(l4) + l4;     /* SEQUENCE OF content */
    const size_t l2 = 1 + rdpDerLengthWidth(l3) + l3;     /* [1] content */
    const size_t l1 = 5 + 1 + rdpDerLengthWidth(l2) + l2; /* outer content */
    return 1 + rdpDerLengthWidth(l1) + l1;
}

size_t rdpEnvelopeWrap(uint8_t *out, size_t capacity, const uint8_t *token, size_t token_length)
{
    if (token_length > kRdpMaxTokenSize)
    {
        return 0;
    }
    const size_t total = rdpEnvelopeSize(token_length);
    if (total > capacity || total > kRdpEnvelopeMax)
    {
        return 0;
    }
    const size_t l6 = token_length;
    const size_t l5 = 1 + rdpDerLengthWidth(l6) + l6;
    const size_t l4 = 1 + rdpDerLengthWidth(l5) + l5;
    const size_t l3 = 1 + rdpDerLengthWidth(l4) + l4;
    const size_t l2 = 1 + rdpDerLengthWidth(l3) + l3;
    const size_t l1 = 5 + 1 + rdpDerLengthWidth(l2) + l2;

    size_t at = 0;
    out[at++] = 0x30;
    at += rdpDerWriteLength(out + at, l1);
    out[at++] = 0xA0;
    out[at++] = 0x03;
    out[at++] = 0x02;
    out[at++] = 0x01;
    out[at++] = 0x06;
    out[at++] = 0xA1;
    at += rdpDerWriteLength(out + at, l2);
    out[at++] = 0x30;
    at += rdpDerWriteLength(out + at, l3);
    out[at++] = 0x30;
    at += rdpDerWriteLength(out + at, l4);
    out[at++] = 0xA0;
    at += rdpDerWriteLength(out + at, l5);
    out[at++] = 0x04;
    at += rdpDerWriteLength(out + at, l6);
    memoryCopy(out + at, token, token_length);
    at += token_length;
    assert(at == total);
    return at;
}

rdp_envelope_result_t rdpEnvelopeRecognize(const uint8_t *data, size_t length, uint8_t expected_type,
                                           rdp_envelope_view_t *view)
{
    static const uint8_t kVersionField[5] = {0xA0, 0x03, 0x02, 0x01, 0x06};
    const size_t         pad_offset = expected_type == kRdpMsgClientAuth ? kRdpClientAuthPadOffset
                                                                          : kRdpServerAcceptPadOffset;
    const size_t         base_size  = expected_type == kRdpMsgClientAuth ? kRdpClientAuthTokenBase
                                                                          : kRdpServerAcceptTokenBase;

    size_t pos = 0;
    size_t value;
    size_t width;

    /* outer SEQUENCE */
    if (length < 1)
    {
        return kRdpEnvelopeNeedMore;
    }
    if (data[0] != 0x30U)
    {
        return kRdpEnvelopeNotPrivate;
    }
    pos = 1;
    switch (rdpDerReadLength(data + pos, length - pos, &value, &width))
    {
    case kDerLenNeed:
        return kRdpEnvelopeNeedMore;
    case kDerLenBad:
        return kRdpEnvelopeNotPrivate;
    case kDerLenOk:
        break;
    }
    const size_t l1 = value;
    pos += width;
    const size_t total = pos + l1;
    if (total > kRdpEnvelopeMax)
    {
        return kRdpEnvelopeNotPrivate; /* never allocate or wait for the declared size */
    }

    /* [0] INTEGER 6 */
    for (size_t i = 0; i < sizeof(kVersionField); ++i)
    {
        if (pos + i >= length)
        {
            return kRdpEnvelopeNeedMore;
        }
        if (data[pos + i] != kVersionField[i])
        {
            return kRdpEnvelopeNotPrivate;
        }
    }
    pos += sizeof(kVersionField);

    /* Each nested level: tag, canonical length, and exact containment. */
    static const uint8_t kTags[5] = {0xA1, 0x30, 0x30, 0xA0, 0x04};
    size_t               lens[5];
    size_t               expected_container = l1 - sizeof(kVersionField);
    for (size_t level = 0; level < 5; ++level)
    {
        if (pos >= length)
        {
            return kRdpEnvelopeNeedMore;
        }
        if (data[pos] != kTags[level])
        {
            return kRdpEnvelopeNotPrivate;
        }
        ++pos;
        switch (rdpDerReadLength(data + pos, length - pos, &value, &width))
        {
        case kDerLenNeed:
            return kRdpEnvelopeNeedMore;
        case kDerLenBad:
            return kRdpEnvelopeNotPrivate;
        case kDerLenOk:
            break;
        }
        /* container content must be exactly tag + length + this content */
        if (1 + width + value != expected_container)
        {
            return kRdpEnvelopeNotPrivate;
        }
        lens[level]        = value;
        expected_container = value;
        pos += width;
    }
    const size_t token_length = lens[4];
    if (token_length < base_size || token_length > base_size + kRdpMaxHandshakePadding)
    {
        return kRdpEnvelopeNotPrivate;
    }
    if (pos + token_length != total)
    {
        return kRdpEnvelopeNotPrivate;
    }

    /* Token prefix checks as bytes arrive. */
    const uint8_t *token = data + pos;
    const size_t   have  = length > pos ? length - pos : 0;
    for (size_t i = 0; i < kRdpTokenFixedHeader && i < have; ++i)
    {
        uint8_t want = 0;
        if (i < 8)
        {
            want = (uint8_t) kRdpMagic[i];
        }
        else if (i == 8)
        {
            want = expected_type;
        }
        else if (i == 9)
        {
            want = kRdpPrivateVersion;
        }
        if (token[i] != want)
        {
            return kRdpEnvelopeNotPrivate;
        }
    }
    if (have >= pad_offset + 2)
    {
        const size_t pad = rdpGetBe16(token + pad_offset);
        if (pad > kRdpMaxHandshakePadding || token_length != base_size + pad)
        {
            return kRdpEnvelopeNotPrivate;
        }
    }

    if (length < total)
    {
        return kRdpEnvelopeNeedMore;
    }
    view->envelope_length = total;
    view->token           = token;
    view->token_length    = token_length;
    return kRdpEnvelopeCompleteCandidate;
}

/* ---- token codecs ---------------------------------------------------------------- */

static void rdpWriteTokenHeader(uint8_t *t, uint8_t type, uint32_t key_id)
{
    memoryCopy(t, kRdpMagic, 8);
    t[8] = type;
    t[9] = kRdpPrivateVersion;
    t[10] = 0;
    t[11] = 0;
    rdpPutBe32(t + 12, key_id);
}

static bool rdpCheckTokenHeader(const uint8_t *t, uint8_t type)
{
    return memoryCompare(t, kRdpMagic, 8) == 0 && t[8] == type && t[9] == kRdpPrivateVersion && t[10] == 0 &&
           t[11] == 0;
}

bool rdpClientAuthDecode(const uint8_t *token, size_t token_length, rdp_client_auth_t *out)
{
    memoryZero(out, sizeof(*out));
    if (token_length < kRdpClientAuthTokenBase || ! rdpCheckTokenHeader(token, kRdpMsgClientAuth))
    {
        return false;
    }
    out->key_id = rdpGetBe32(token + 12);
    memoryCopy(out->nonce, token + 16, kRdpNonceSize);
    out->max_frame_body  = rdpGetBe32(token + 48);
    out->padding_length  = rdpGetBe16(token + kRdpClientAuthPadOffset);
    if (out->padding_length > kRdpMaxHandshakePadding || token_length != (size_t) kRdpClientAuthTokenBase + out->padding_length ||
        out->max_frame_body < kRdpMinFrameBody || out->max_frame_body > kRdpMaxFrameBody)
    {
        return false;
    }
    memoryCopy(out->proof, token + token_length - kRdpProofSize, kRdpProofSize);
    return true;
}

size_t rdpClientAuthBuild(uint8_t *out, size_t capacity, const rdp_client_auth_params_t *p,
                          const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                          const rdp_digest_t *prelude_hash)
{
    if (p->padding_length > kRdpMaxHandshakePadding || (p->padding_length > 0 && p->padding == NULL) ||
        p->max_frame_body < kRdpMinFrameBody || p->max_frame_body > kRdpMaxFrameBody)
    {
        return 0;
    }
    const size_t token_length = kRdpClientAuthTokenBase + p->padding_length;
    uint8_t      token[kRdpMaxTokenSize];
    memoryZero(token, sizeof(token));
    rdpWriteTokenHeader(token, kRdpMsgClientAuth, p->key_id);
    memoryCopy(token + 16, p->nonce, kRdpNonceSize);
    rdpPutBe32(token + 48, p->max_frame_body);
    rdpPutBe16(token + kRdpClientAuthPadOffset, p->padding_length);
    if (p->padding_length > 0)
    {
        memoryCopy(token + kRdpClientAuthPadOffset + 2, p->padding, p->padding_length);
    }
    /* proof bytes stay zero for M0 */
    const size_t size = rdpEnvelopeWrap(out, capacity, token, token_length);
    if (size == 0)
    {
        return 0;
    }
    uint8_t proof[kRdpProofSize];
    if (! rdpComputeProof(proof, kRdpLabelClient, sizeof(kRdpLabelClient) - 1, psk, exporter, prelude_hash, out, size))
    {
        return 0;
    }
    memoryCopy(out + size - kRdpProofSize, proof, kRdpProofSize);
    return size;
}

bool rdpClientAuthVerify(const uint8_t *envelope, size_t envelope_length, const rdp_client_auth_t *decoded,
                         const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                         const rdp_digest_t *prelude_hash)
{
    if (envelope_length < kRdpProofSize || envelope_length > kRdpEnvelopeMax)
    {
        return false;
    }
    uint8_t m0[kRdpEnvelopeMax];
    memoryCopy(m0, envelope, envelope_length);
    memoryZero(m0 + envelope_length - kRdpProofSize, kRdpProofSize);
    uint8_t expected[kRdpProofSize];
    if (! rdpComputeProof(expected, kRdpLabelClient, sizeof(kRdpLabelClient) - 1, psk, exporter, prelude_hash, m0,
                          envelope_length))
    {
        return false;
    }
    const bool equal = wCryptoEqual(expected, decoded->proof, kRdpProofSize);
    wCryptoZero(expected, sizeof(expected));
    return equal;
}

bool rdpServerAcceptDecode(const uint8_t *token, size_t token_length, rdp_server_accept_t *out)
{
    memoryZero(out, sizeof(*out));
    if (token_length < kRdpServerAcceptTokenBase || ! rdpCheckTokenHeader(token, kRdpMsgServerAccept))
    {
        return false;
    }
    out->key_id = rdpGetBe32(token + 12);
    memoryCopy(out->client_hash.bytes, token + 16, kRdpDigestSize);
    memoryCopy(out->nonce, token + 48, kRdpNonceSize);
    out->selected_max_frame_body = rdpGetBe32(token + 80);
    out->padding_length          = rdpGetBe16(token + kRdpServerAcceptPadOffset);
    if (out->padding_length > kRdpMaxHandshakePadding ||
        token_length != (size_t) kRdpServerAcceptTokenBase + out->padding_length ||
        out->selected_max_frame_body < kRdpMinFrameBody || out->selected_max_frame_body > kRdpMaxFrameBody)
    {
        return false;
    }
    memoryCopy(out->proof, token + token_length - kRdpProofSize, kRdpProofSize);
    return true;
}

size_t rdpServerAcceptBuild(uint8_t *out, size_t capacity, const rdp_server_accept_params_t *p,
                            const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                            const rdp_digest_t *prelude_hash)
{
    if (p->padding_length > kRdpMaxHandshakePadding || (p->padding_length > 0 && p->padding == NULL) ||
        p->selected_max_frame_body < kRdpMinFrameBody || p->selected_max_frame_body > kRdpMaxFrameBody)
    {
        return 0;
    }
    const size_t token_length = kRdpServerAcceptTokenBase + p->padding_length;
    uint8_t      token[kRdpMaxTokenSize];
    memoryZero(token, sizeof(token));
    rdpWriteTokenHeader(token, kRdpMsgServerAccept, p->key_id);
    memoryCopy(token + 16, p->client_hash.bytes, kRdpDigestSize);
    memoryCopy(token + 48, p->nonce, kRdpNonceSize);
    rdpPutBe32(token + 80, p->selected_max_frame_body);
    rdpPutBe16(token + kRdpServerAcceptPadOffset, p->padding_length);
    if (p->padding_length > 0)
    {
        memoryCopy(token + kRdpServerAcceptPadOffset + 2, p->padding, p->padding_length);
    }
    const size_t size = rdpEnvelopeWrap(out, capacity, token, token_length);
    if (size == 0)
    {
        return 0;
    }
    uint8_t proof[kRdpProofSize];
    if (! rdpComputeProof(proof, kRdpLabelServer, sizeof(kRdpLabelServer) - 1, psk, exporter, prelude_hash, out, size))
    {
        return 0;
    }
    memoryCopy(out + size - kRdpProofSize, proof, kRdpProofSize);
    return size;
}

bool rdpServerAcceptVerify(const uint8_t *envelope, size_t envelope_length, const rdp_server_accept_t *decoded,
                           const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                           const rdp_digest_t *prelude_hash)
{
    if (envelope_length < kRdpProofSize || envelope_length > kRdpEnvelopeMax)
    {
        return false;
    }
    uint8_t m0[kRdpEnvelopeMax];
    memoryCopy(m0, envelope, envelope_length);
    memoryZero(m0 + envelope_length - kRdpProofSize, kRdpProofSize);
    uint8_t expected[kRdpProofSize];
    if (! rdpComputeProof(expected, kRdpLabelServer, sizeof(kRdpLabelServer) - 1, psk, exporter, prelude_hash, m0,
                          envelope_length))
    {
        return false;
    }
    const bool equal = wCryptoEqual(expected, decoded->proof, kRdpProofSize);
    wCryptoZero(expected, sizeof(expected));
    return equal;
}

bool rdpServerAcceptCheckAgainstOffer(const rdp_server_accept_t *accept, uint32_t expected_key_id,
                                      const rdp_digest_t *sent_client_hash, uint32_t offered_max_frame_body)
{
    if (accept->key_id != expected_key_id || ! wCryptoEqual(accept->client_hash.bytes, sent_client_hash->bytes, kRdpDigestSize))
    {
        return false;
    }
    return kRdpMinFrameBody <= accept->selected_max_frame_body &&
           accept->selected_max_frame_body <= offered_max_frame_body && offered_max_frame_body <= kRdpMaxFrameBody;
}

uint32_t rdpSelectFrameBody(uint32_t client_offer, uint32_t server_maximum)
{
    if (client_offer < kRdpMinFrameBody || client_offer > kRdpMaxFrameBody || server_maximum < kRdpMinFrameBody ||
        server_maximum > kRdpMaxFrameBody)
    {
        return 0;
    }
    return client_offer < server_maximum ? client_offer : server_maximum;
}
