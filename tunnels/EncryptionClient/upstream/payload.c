#include "structure.h"

#include "loggers/network_logger.h"

void encryptionclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    encryptionclient_lstate_t       *ls            = lineGetState(l, t);
    const encryptionclient_tstate_t *ts            = tunnelGetState(t);
    const uint32_t                   plaintext_len = sbufGetLength(buf);

    if (ls->datagram ? plaintext_len > ts->max_frame_payload : plaintext_len == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    assert(t->node->required_padding_left >= kEncryptionFramePrefixSize);
    if (plaintext_len > ts->max_frame_payload)
    {
        buffer_pool_t *pool = lineGetBufferPool(l);
        while (buf != NULL)
        {
            sbuf_t *frame = encryptionStreamTakeChunk(&buf, pool, ts->max_frame_payload);
            if (encryptionEncodeFrame(ts->algorithm, ts->key, &frame) != kWCryptoOk)
            {
                LOGW("EncryptionClient: failed to encrypt payload chunk, closing line");
                bufferpoolReuseBuffer(pool, frame);
                if (buf != NULL)
                    bufferpoolReuseBuffer(pool, buf);
                tunnelCloseFrom(t, l, encryptionclientLinestateDestroy);
                return;
            }
            tunnelNextUpStreamPayload(t, l, frame);
        }
        return;
    }

    buf = sbufEnsureHeadroom(lineGetBufferPool(l), buf, kEncryptionFramePrefixSize);
    if (encryptionEncodeFrame(ts->algorithm, ts->key, &buf) != kWCryptoOk)
    {
        LOGW("EncryptionClient: failed to encrypt payload, closing line");
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l, encryptionclientLinestateDestroy);
        return;
    }

    tunnelNextUpStreamPayload(t, l, buf);
}
