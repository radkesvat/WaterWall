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

    if (ls->pending_encode != NULL)
    {
        if (! bufferqueueTryPushBack(ls->pending_encode, &buf))
        {
            LOGW("EncryptionClient: nested plaintext backlog limit exceeded, closing line");
            lineReuseBuffer(l, buf);
            encryptionclientCloseLineBidirectional(t, l);
        }
        return;
    }

    if (plaintext_len > ts->max_frame_payload)
    {
        buffer_pool_t            *pool = lineGetBufferPool(l);
        encryption_stream_batch_t batch;
        encryptionStreamBatchInit(&batch, buf);
        ls->pending_encode = &batch.pending;
        sbuf_t *frame_buf;
        while ((frame_buf = encryptionStreamBatchTake(&batch, pool, ts->max_frame_payload)) != NULL)
        {
            if (encryptionEncodeFrame(ts->algorithm, ts->key, &frame_buf) != kWCryptoOk)
            {
                LOGW("EncryptionClient: failed to encrypt payload chunk, closing line");
                bufferpoolReuseBuffer(pool, frame_buf);
                ls->pending_encode = NULL;
                encryptionStreamBatchDestroy(&batch, pool);
                encryptionclientCloseLineBidirectional(t, l);
                return;
            }

            if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, frame_buf) ||
                ls->pending_encode != &batch.pending)
            {
                encryptionStreamBatchDestroy(&batch, pool);
                return;
            }
        }

        ls->pending_encode = NULL;
        encryptionStreamBatchDestroy(&batch, pool);
        return;
    }

    if (encryptionEncodeFrame(ts->algorithm, ts->key, &buf) != kWCryptoOk)
    {
        LOGW("EncryptionClient: failed to encrypt payload, closing line");
        lineReuseBuffer(l, buf);
        encryptionclientCloseLineBidirectional(t, l);
        return;
    }

    tunnelNextUpStreamPayload(t, l, buf);
}
