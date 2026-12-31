#include "loggers/network_logger.h"
#include "structure.h"

void obfuscatorclientEncodeStream(tunnel_t *t, line_t *l, input_t *input)
{
    const obfuscatorclient_tstate_t *ts     = tunnelGetState(t);
    sbuf_t                          *source = inputTake(input);
    while (source)
    {
        sbuf_t *out = obfuscatorTakeEncodedBatch(lineGetBufferPool(l), &source, ts->skip, ts->xor_key);
        assert(tunnelStreamBufferFits(out));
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
