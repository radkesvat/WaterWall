#include "structure.h"

#include "loggers/network_logger.h"
#include "net/datagram_peer.h"

void encryptionserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    encryptionserver_lstate_t       *ls            = lineGetState(l, t);
    const encryptionserver_tstate_t *ts            = tunnelGetState(t);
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
                LOGW("EncryptionServer: failed to encrypt payload chunk, closing line");
                bufferpoolReuseBuffer(pool, frame);
                if (buf != NULL)
                    bufferpoolReuseBuffer(pool, buf);
                tunnelFailLine(t, l);
                return;
            }
            tunnelPrevDownstreamPayload(t, l, frame);
        }
        return;
    }

    /* A packet-balanced reply reserves the beginning of headroom for its
     * sender. Grow both ends together before the codec can replace it. */
    const uint16_t tagged_padding = kEncryptionFramePrefixSize + sizeof(datagram_peer_t);
    if (ls->datagram && (buf->flags & kSbufFlagDatagramPeer) != 0 &&
        (sbufGetHeadroom(buf) < tagged_padding || sbufGetTailroom(buf) < kEncryptionTagSize))
    {
        buffer_pool_t *pool        = lineGetBufferPool(l);
        sbuf_t        *replacement = bufferpoolGetBestFit(
            pool, plaintext_len + kEncryptionTagSize, max(tagged_padding, bufferpoolGetLargeBufferPadding(pool)));
        sbufWriteBuf(replacement, buf, plaintext_len);
        sbufSetLength(replacement, plaintext_len);
        sbufSetRecalculateChecksum(replacement, sbufGetRecalculateChecksum(buf));
        datagramPeerCopy(buf, replacement);
        lineReuseBuffer(l, buf);
        buf = replacement;
    }
    else
        buf = sbufEnsureHeadroom(lineGetBufferPool(l), buf, kEncryptionFramePrefixSize);
    if (encryptionEncodeFrame(ts->algorithm, ts->key, &buf) != kWCryptoOk)
    {
        LOGW("EncryptionServer: failed to encrypt payload, closing line");
        lineReuseBuffer(l, buf);
        if (ls->datagram)
            tunnelCloseFrom(t, l);
        else
            tunnelFailLine(t, l);
        return;
    }

    tunnelPrevDownstreamPayload(t, l, buf);
}
