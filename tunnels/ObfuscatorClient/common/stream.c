#include "loggers/network_logger.h"
#include "structure.h"

void obfuscatorclientEncodeStream(tunnel_t *t, line_t *l, input_t *input)
{
    const obfuscatorclient_tstate_t *ts = tunnelGetState(t);
    while (inputHasItem(input))
    {
        sbuf_t *buf = inputLength(input) > kTunnelPayloadHandoffBytes
                          ? streamTakeBytes(inputStream(input), kObfuscatorWholeRecords)
                          : inputTake(input);
        if (! buf)
            return;
        const size_t incoming_bytes = sbufGetLength(buf);
        sbuf_t      *out            = obfuscatorEncodeStream(lineGetBufferPool(l), buf, ts->skip, ts->xor_key);
        if (! out)
        {
            LOGW(
                "ObfuscatorClient: closing connection: encoded aggregate allocation geometry refused (input_bytes=%zu)",
                incoming_bytes);
            tunnelFailLine(t, l);
            return;
        }
        tunnelNextUpstreamPayload(t, l, out);
    }
}

void obfuscatorclientDecodeStream(tunnel_t *t, line_t *l, stream_input_t *stream)
{
    const obfuscatorclient_tstate_t *ts = tunnelGetState(t);
    streamDiscardEmpty(stream);
    while (streamAvailable(stream) >= kObfuscatorTlsRecordHeaderSize)
    {
        sbuf_t *out;
        switch (obfuscatorDecodeStream(lineGetBufferPool(l), stream, ts->skip, ts->xor_key, &out))
        {
        case kObfuscatorDecodeReady:
            tunnelPrevDownstreamPayload(t, l, out);
            break;
        case kObfuscatorDecodeInvalid:
            LOGW("ObfuscatorClient: closing connection: invalid TLS-like record type or version");
            tunnelFailLine(t, l);
            return;
        case kObfuscatorDecodeIncomplete:
        case kObfuscatorDecodeFailed:
            return;
        }
    }
}
