#include "VmessCommon/record_reader.h"

vmess_record_status_t vmessRecordPrepare(vmess_body_ctx_t *crypto, stream_input_t *stream)
{
    assert(crypto && ! crypto->raw && ! crypto->encrypt && ! crypto->failed && ! crypto->ended);
    if (! crypto->pending)
    {
        const size_t prefix_length = vmessBodyLengthSize(crypto);
        if (streamAvailable(stream) < prefix_length)
            return kVmessRecordNeedMore;
        const uint8_t *prefix = streamPeek(stream, prefix_length);
        if (! prefix)
            return kVmessRecordLimitError;
        uint32_t length;
        if (vmessBodyLengthOpen(crypto, prefix, prefix_length, &length) != kWCryptoOk)
            return kVmessRecordLengthError;
        assert(length == crypto->pending_wire_length && length <= VMESS_MAX_BODY_WIRE_SIZE);
        streamConsume(stream, prefix_length);
    }

    return streamAvailable(stream) < crypto->pending_wire_length ? kVmessRecordNeedMore : kVmessRecordReady;
}

vmess_record_result_t vmessRecordTake(vmess_body_ctx_t *crypto, stream_input_t *stream, buffer_pool_t *pool)
{
    const uint32_t length = crypto->pending_wire_length;
    assert(crypto->pending && streamAvailable(stream) >= length);
    /* Framed NONE can signal EOF with just a zero length. Encrypted EOF
     * has a nonempty tag and must pass the same body check as any record. */
    sbuf_t *body = length ? streamTakeBytes(stream, length) : NULL;
    if (length && ! body)
        return (vmess_record_result_t) {.status = kVmessRecordLimitError};
    assert(! body || ! sbufIsSplice(body));
    uint8_t               *bytes            = body ? sbufGetMutablePtr(body) : NULL;
    size_t                 plaintext_length = 0;
    bool                   eof              = false;
    const wcrypto_status_t status = vmessBodyOpen(crypto, bytes, length, bytes, length, &plaintext_length, &eof);
    if (status != kWCryptoOk || eof)
    {
        if (body)
            bufferpoolReuseBuffer(pool, body);
        return (vmess_record_result_t) {.status = status != kWCryptoOk ? kVmessRecordBodyError : kVmessRecordEof};
    }
    assert(body && plaintext_length);
    sbufSetLength(body, plaintext_length);
    return (vmess_record_result_t) {.status = kVmessRecordPayload, .payload = body};
}
