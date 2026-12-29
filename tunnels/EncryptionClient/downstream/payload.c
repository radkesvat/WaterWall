#include "structure.h"

#include "loggers/network_logger.h"

static bool decodeAndForward(tunnel_t *t, line_t *l, const encryptionclient_tstate_t *ts, sbuf_t *frame, bool datagram)
{
    if (encryptionDecodeFrame(ts->algorithm, ts->key, frame) != kWCryptoOk)
    {
        LOGW("EncryptionClient: failed to decrypt frame, closing line");
        lineReuseBuffer(l, frame);
        if (datagram)
            tunnelCloseFrom(t, l);
        else
            tunnelFailLine(t, l);
        return false;
    }

    tunnelPrevDownstreamPayload(t, l, frame);
    return true;
}

input_result_t encryptionclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    const encryptionclient_tstate_t *ts     = tunnelGetState(t);
    stream_input_t                  *stream = inputStream(input);
    if (stream == NULL)
    {
        sbuf_t *buf = inputTake(input);
        if (! encryptionDatagramHasFrame(buf, ts->max_frame_payload))
        {
            LOGW("EncryptionClient: closing line: invalid encrypted datagram record");
            lineReuseBuffer(l, buf);
            tunnelCloseFrom(t, l);
            return kInputReady;
        }
        discard decodeAndForward(t, l, ts, buf, true);
        return kInputReady;
    }

    streamDiscardEmpty(stream);
    while (streamAvailable(stream) >= kEncryptionTlsHeaderSize)
    {
        sbuf_t                   *frame_buffer;
        encryption_frame_result_t read_result = encryptionReadFrame(stream, ts->max_frame_payload, &frame_buffer);
        if (read_result == kEncryptionFrameInvalid)
        {
            const uint8_t *header = streamPeek(stream, kEncryptionTlsHeaderSize);
            if (header == NULL)
                return kInputReady;
            const unsigned body_bytes     = ((unsigned) header[3] << 8) | header[4];
            const bool     header_invalid = header[0] != kEncryptionTlsApplicationData ||
                                        header[1] != kEncryptionTlsVersionMajor ||
                                        header[2] != kEncryptionTlsVersionMinor;
            LOGW("EncryptionClient: closing connection: invalid encrypted frame %s "
                 "(body_bytes=%u, minimum_body_bytes=%u, effective_body_limit_bytes=%u, max_frame_payload=%u)",
                 header_invalid ? "type/version" : "body length",
                 body_bytes,
                 (unsigned) (kEncryptionNonceSize + kEncryptionTagSize),
                 ts->max_frame_payload + kEncryptionNonceSize + kEncryptionTagSize,
                 ts->max_frame_payload);
            tunnelFailLine(t, l);
            return kInputReady;
        }

        if (read_result != kEncryptionFrameReady || ! decodeAndForward(t, l, ts, frame_buffer, false))
            return kInputReady;
    }
    return kInputReady;
}
