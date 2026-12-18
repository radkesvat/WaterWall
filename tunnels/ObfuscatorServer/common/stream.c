#include "loggers/network_logger.h"
#include "structure.h"

void obfuscatorserverEncodeStream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    obfuscatorserver_tstate_t *ts             = tunnelGetState(t);
    const size_t               incoming_bytes = sbufGetLength(buf);
    sbuf_t                    *out = obfuscatorEncodeStream(lineGetBufferPool(l), buf, ts->skip, ts->xor_key);
    if (! out)
    {
        LOGW("ObfuscatorServer: closing connection: encoded aggregate allocation geometry refused (input_bytes=%zu)",
             incoming_bytes);
        tunnelCloseFrom(t, l, obfuscatorserverLinestateDestroy);
        return;
    }
    tunnelPrevDownStreamPayload(t, l, out);
}

void obfuscatorserverDecodeStream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    obfuscatorserver_tstate_t *ts = tunnelGetState(t);
    obfuscatorserver_lstate_t *ls = lineGetState(l, t);
    sbuf_t                    *out;
    const size_t               retained_bytes = bufferstreamGetLength(&ls->read_stream);
    const size_t               incoming_bytes = sbufGetLength(buf);
    switch (obfuscatorDecodeStream(ls, buf, ts->skip, ts->xor_key, &out))
    {
    case kObfuscatorDecodeReady:
        tunnelNextUpStreamPayload(t, l, out);
        return;
    case kObfuscatorDecodeIncomplete:
        return;
    case kObfuscatorDecodeInvalid:
        LOGW("ObfuscatorServer: closing connection: invalid TLS-like record type or version");
        tunnelCloseFrom(t, l, obfuscatorserverLinestateDestroy);
        return;
    case kObfuscatorDecodeStorageRefused:
        LOGW("ObfuscatorServer: closing connection: incomplete record allocation geometry refused");
        tunnelCloseFrom(t, l, obfuscatorserverLinestateDestroy);
        return;
    case kObfuscatorDecodeOverflow:
        LOGW("ObfuscatorServer: closing connection: receive retention limit exceeded "
             "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u)",
             retained_bytes,
             incoming_bytes,
             (unsigned) kObfuscatorMaxBufferedStreamBytes);
        tunnelCloseFrom(t, l, obfuscatorserverLinestateDestroy);
        return;
    }
}
