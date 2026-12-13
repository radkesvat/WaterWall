#include "RealityCommon/record.h"

static WCRYPTO_MUST_USE wcrypto_status_t realityV2EncryptAead(uint32_t algorithm, unsigned char *dst,
                                                              size_t dst_capacity, const unsigned char *src,
                                                              size_t src_len, const unsigned char *ad, size_t ad_len,
                                                              const unsigned char *nonce, const unsigned char *key)
{
    if (algorithm == kRealityV2AlgorithmChaCha20Poly1305)
    {
        return wCryptoChaCha20Poly1305Encrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
    }

    if (algorithm == kRealityV2AlgorithmAes256Gcm)
    {
        return wCryptoAes256GcmEncrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
    }

    return kWCryptoUnavailable;
}

static WCRYPTO_MUST_USE wcrypto_status_t realityV2DecryptAead(uint32_t algorithm, unsigned char *dst,
                                                              size_t dst_capacity, const unsigned char *src,
                                                              size_t src_len, const unsigned char *ad, size_t ad_len,
                                                              const unsigned char *nonce, const unsigned char *key)
{
    if (algorithm == kRealityV2AlgorithmChaCha20Poly1305)
    {
        return wCryptoChaCha20Poly1305Decrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
    }

    if (algorithm == kRealityV2AlgorithmAes256Gcm)
    {
        return wCryptoAes256GcmDecrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
    }

    return kWCryptoUnavailable;
}

static bool buildRecordAad(const reality_v2_record_context_t *context, const reality_v2_record_descriptor_t *descriptor,
                           const uint8_t *frame, uint8_t aad[kRealityV2RecordAadMaxSize], size_t *aad_len)
{
    return realityV2BuildRecordAad(descriptor,
                                   context->direction,
                                   context->sequence,
                                   context->session_id,
                                   frame,
                                   frame + kRealityV2TlsRecordHeaderSize,
                                   descriptor->visible_prefix_len,
                                   aad,
                                   aad_len);
}

sbuf_t *realityV2SealRecord(const reality_v2_record_context_t    *context,
                            const reality_v2_record_descriptor_t *descriptor, buffer_pool_t *pool,
                            const uint64_t *explicit_nonce, const uint8_t *plaintext, uint32_t len)
{
    reality_v2_record_layout_t layout;
    if (! realityV2CalculateDescriptorLayout(descriptor, len, &layout))
    {
        return NULL;
    }

    uint32_t frame_len = kRealityV2TlsRecordHeaderSize + layout.wire_body_len;
    sbuf_t  *buf       = bufferpoolGetBestFit(pool, frame_len, bufferpoolGetLargeBufferPadding(pool));
    uint8_t *frame     = sbufGetMutablePtr(buf);
    frame[0]           = descriptor->outer_content_type;
    frame[1]           = 0x03;
    frame[2]           = 0x03;
    frame[3]           = (uint8_t) (layout.wire_body_len >> 8);
    frame[4]           = (uint8_t) layout.wire_body_len;

    uint8_t *prefix = frame + kRealityV2TlsRecordHeaderSize;
    if (explicit_nonce != NULL)
    {
        assert(descriptor->profile.profile_id == kRealityV2RecordProfileTls12Gcm);
        realityV2WriteBe64(prefix, *explicit_nonce);
    }
    else if (descriptor->visible_prefix_len != 0)
    {
        getRandomBytes(prefix, descriptor->visible_prefix_len);
    }

    uint8_t *ciphertext = prefix + descriptor->visible_prefix_len;
    uint8_t  aad[kRealityV2RecordAadMaxSize];
    size_t   aad_len = 0;
    if (! realityV2BuildInnerPlaintext(descriptor, plaintext, len, ciphertext, layout.inner_plaintext_len) ||
        ! buildRecordAad(context, descriptor, frame, aad, &aad_len))
    {
        bufferpoolReuseBuffer(pool, buf);
        return NULL;
    }

    uint8_t nonce[kRealityV2IvSize];
    realityV2BuildNonce(context->iv, context->sequence, nonce);
    size_t           capacity = sbufGetWritableCapacity(buf) - (size_t) (ciphertext - frame);
    wcrypto_status_t result   = realityV2EncryptAead(context->algorithm,
                                                   ciphertext,
                                                   capacity,
                                                   ciphertext,
                                                   layout.inner_plaintext_len,
                                                   aad,
                                                   aad_len,
                                                   nonce,
                                                   context->key);
    memoryZero(nonce, sizeof(nonce));
    memoryZero(aad, sizeof(aad));
    if (result != kWCryptoOk)
    {
        bufferpoolReuseBuffer(pool, buf);
        return NULL;
    }

    sbufSetLength(buf, frame_len);
    return buf;
}

static WCRYPTO_MUST_USE wcrypto_status_t decryptRecord(const reality_v2_record_context_t    *context,
                                                       const reality_v2_record_descriptor_t *descriptor, sbuf_t *buf,
                                                       const uint8_t nonce[kRealityV2IvSize])
{
    uint8_t *frame = sbufGetMutablePtr(buf);
    uint8_t  aad[kRealityV2RecordAadMaxSize];
    size_t   aad_len = 0;
    if (! buildRecordAad(context, descriptor, frame, aad, &aad_len))
    {
        return kWCryptoInvalidArgument;
    }

    uint32_t         offset     = kRealityV2TlsRecordHeaderSize + descriptor->visible_prefix_len;
    uint8_t         *ciphertext = frame + offset;
    wcrypto_status_t result     = realityV2DecryptAead(context->algorithm,
                                                   ciphertext,
                                                   sbufGetWritableCapacity(buf) - offset,
                                                   ciphertext,
                                                   sbufGetLength(buf) - offset,
                                                   aad,
                                                   aad_len,
                                                   nonce,
                                                   context->key);
    memoryZero(aad, sizeof(aad));
    return result;
}

bool realityV2OpenRecord(const reality_v2_record_context_t *context, reality_v2_record_descriptor_t descriptor,
                         sbuf_t *buf, uint8_t *alert)
{
    assert(! sbufIsSplice(buf));
    assert(sbufGetLength(buf) >= kRealityV2TlsRecordHeaderSize);
    uint8_t *frame    = sbufGetMutablePtr(buf);
    uint32_t body_len = ((uint32_t) frame[3] << 8) | frame[4];
    assert(sbufGetLength(buf) == kRealityV2TlsRecordHeaderSize + body_len);
    assert(realityV2ValidateDescriptorBodyLength(&descriptor, body_len));

    uint32_t offset         = kRealityV2TlsRecordHeaderSize + descriptor.visible_prefix_len;
    uint8_t *ciphertext     = frame + offset;
    uint32_t ciphertext_len = body_len - descriptor.visible_prefix_len;

    /* A TLS 1.3 alert and a two-byte application payload share the same envelope.
     * Classification tries the alert first. An in-place failure can overwrite
     * ciphertext, so keep these few bytes for the possible second attempt. */
    reality_v2_record_descriptor_t application = {0};
    bool                           ambiguous =
        descriptor.tls_version == kRealityV2Tls13 && descriptor.record_kind == kRealityV2RecordKindAlert &&
        realityV2BuildRecordDescriptor(
            descriptor.tls_version, &descriptor.profile, kRealityV2RecordKindApplicationData, &application) &&
        application.outer_content_type == frame[0] && realityV2ValidateDescriptorBodyLength(&application, body_len);
    uint8_t backup[kRealityV2AlertMessageSize + 1U + kRealityV2TagSize];
    if (ambiguous)
    {
        if (ciphertext_len != sizeof(backup))
        {
            return false;
        }
        memoryCopy(backup, ciphertext, ciphertext_len);
    }

    uint8_t nonce[kRealityV2IvSize];
    realityV2BuildNonce(context->iv, context->sequence, nonce);
    wcrypto_status_t result = decryptRecord(context, &descriptor, buf, nonce);
    if (ambiguous && realityV2ShouldRetryAmbiguousTls13Decrypt(result))
    {
        memoryCopy(ciphertext, backup, ciphertext_len);
        descriptor = application;
        result     = decryptRecord(context, &descriptor, buf, nonce);
    }
    memoryZero(nonce, sizeof(nonce));
    memoryZero(backup, sizeof(backup));
    if (result != kWCryptoOk)
    {
        return false;
    }

    uint32_t payload_offset;
    uint32_t payload_len;
    if (! realityV2ValidateInnerPlaintext(
            &descriptor, ciphertext, ciphertext_len - kRealityV2TagSize, &payload_offset, &payload_len))
    {
        return false;
    }

    uint8_t parsed_alert = kRealityV2AlertInvalid;
    if (descriptor.record_kind == kRealityV2RecordKindAlert &&
        ! realityV2ParseAlert(ciphertext + payload_offset, payload_len, &parsed_alert))
    {
        return false;
    }

    *alert = parsed_alert;
    sbufShiftRight(buf, offset + payload_offset);
    sbufSetLength(buf, payload_len);
    return true;
}

static WCRYPTO_MUST_USE wcrypto_status_t decryptControl(void *context, unsigned char *dst, size_t dst_capacity,
                                                        const unsigned char *src, size_t src_len,
                                                        const unsigned char *ad, size_t ad_len,
                                                        const unsigned char *nonce, const unsigned char *key)
{
    const uint32_t *algorithm = context;
    return realityV2DecryptAead(*algorithm, dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
}

reality_v2_control_result_t realityV2CheckControl(const reality_v2_record_context_t *context,
                                                  const reality_v2_record_profile_t *profile, uint8_t expected_kind,
                                                  const sbuf_t *record)
{
    const size_t                   size = sbufGetLength(record);
    reality_v2_record_descriptor_t descriptor;
    if (size < kRealityV2TlsRecordHeaderSize + kRealityV2ControlMinTlsRecordBody ||
        size > kRealityV2TlsRecordHeaderSize + kRealityV2ControlMaxTlsRecordBody ||
        ! realityV2BuildRecordDescriptor(kRealityV2Tls13, profile, expected_kind, &descriptor))
        return kRealityV2ControlUnmatched;

    /* Use separate plaintext storage. A failed trial must leave the entire
     * original record intact for the TLS engine or visitor. */
    uint8_t  plaintext[kRealityV2ControlMaxInnerPlaintext];
    uint32_t offset, len;
    uint32_t algorithm = context->algorithm;
    bool     opened    = realityV2TryDecryptExpectedRecord(&descriptor,
                                                    context->direction,
                                                    context->sequence,
                                                    context->session_id,
                                                    context->key,
                                                    context->iv,
                                                    sbufGetRawPtr(record),
                                                    size,
                                                    decryptControl,
                                                    &algorithm,
                                                    plaintext,
                                                    sizeof(plaintext),
                                                    &offset,
                                                    &len);
    bool     accepted  = opened && realityV2ParseControl(expected_kind, plaintext + offset, len);
    memoryZero(plaintext, sizeof(plaintext));
    if (! opened)
        return kRealityV2ControlUnmatched;
    return accepted ? kRealityV2ControlAccepted : kRealityV2ControlMalformed;
}
