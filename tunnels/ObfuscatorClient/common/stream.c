#include "loggers/network_logger.h"
#include "structure.h"

void obfuscatorclientEncodeStream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    obfuscatorclient_tstate_t *ts             = tunnelGetState(t);
    const size_t               incoming_bytes = sbufGetLength(buf);
    sbuf_t                    *out = obfuscatorEncodeStream(lineGetBufferPool(l), buf, ts->skip, ts->xor_key);
    if (! out)
    {
        LOGW("ObfuscatorClient: closing connection: encoded aggregate allocation geometry refused (input_bytes=%zu)",
             incoming_bytes);
        tunnelCloseFrom(t, l, obfuscatorclientLinestateDestroy);
        return;
    }
    tunnelNextUpstreamPayload(t, l, out);
}

void obfuscatorclientDecodeStream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    obfuscatorclient_tstate_t *ts = tunnelGetState(t);
    obfuscatorclient_lstate_t *ls = lineGetState(l, t);
    sbuf_t                    *out;
    const size_t               retained_bytes = bufferstreamGetLength(&ls->read_stream);
    const size_t               incoming_bytes = sbufGetLength(buf);
    switch (obfuscatorDecodeStream(ls, buf, ts->skip, ts->xor_key, &out))
    {
    case kObfuscatorDecodeReady:
        tunnelPrevDownstreamPayload(t, l, out);
        return;
    case kObfuscatorDecodeIncomplete:
        return;
    case kObfuscatorDecodeInvalid:
        LOGW("ObfuscatorClient: closing connection: invalid TLS-like record type or version");
        tunnelCloseFrom(t, l, obfuscatorclientLinestateDestroy);
        return;
    case kObfuscatorDecodeStorageRefused:
        LOGW("ObfuscatorClient: closing connection: incomplete record allocation geometry refused");
        tunnelCloseFrom(t, l, obfuscatorclientLinestateDestroy);
        return;
    case kObfuscatorDecodeOverflow:
        LOGW("ObfuscatorClient: closing connection: receive retention limit exceeded "
             "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u)",
             retained_bytes,
             incoming_bytes,
             (unsigned) kObfuscatorMaxBufferedStreamBytes);
        tunnelCloseFrom(t, l, obfuscatorclientLinestateDestroy);
        return;
    }
}
