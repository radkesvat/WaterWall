#include "loggers/network_logger.h"
#include "structure.h"

void obfuscatorserverEncodeStream(tunnel_t *t, line_t *l, input_t *input)
{
    const obfuscatorserver_tstate_t *ts = tunnelGetState(t);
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
                "ObfuscatorServer: closing connection: encoded aggregate allocation geometry refused (input_bytes=%zu)",
                incoming_bytes);
            tunnelFailLine(t, l);
            return;
        }
        tunnelPrevDownstreamPayload(t, l, out);
    }
}

void obfuscatorserverDecodeStream(tunnel_t *t, line_t *l, stream_input_t *stream)
{
    const obfuscatorserver_tstate_t *ts = tunnelGetState(t);
    streamDiscardEmpty(stream);
    while (streamAvailable(stream) >= kObfuscatorTlsRecordHeaderSize)
    {
        sbuf_t *out;
        switch (obfuscatorDecodeStream(lineGetBufferPool(l), stream, ts->skip, ts->xor_key, &out))
        {
        case kObfuscatorDecodeReady:
            tunnelNextUpstreamPayload(t, l, out);
            break;
        case kObfuscatorDecodeInvalid:
            LOGW("ObfuscatorServer: closing connection: invalid TLS-like record type or version");
            tunnelFailLine(t, l);
            return;
        case kObfuscatorDecodeIncomplete:
        case kObfuscatorDecodeFailed:
            return;
        }
    }
}
