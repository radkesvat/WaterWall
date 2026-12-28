#include "structure.h"

#include "loggers/network_logger.h"

static bool packetTransform(tunnel_t *t, line_t *l, sbuf_t **buf, bool upstream)
{
    assert(lineIsOnCurrentWorker(l));
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    encryptionserver_tstate_t       *ts     = tunnelGetState(t);
    const bool                       encode = ! upstream;
    const uint8_t                   *key    = upstream ? ts->key : ts->packet_download_key;
    const size_t                     input_bytes = sbufGetLength(*buf);
    if (encode)
    {
        assert(t->node->required_padding_left >= kEncryptionPacketNonceSize);
        if (input_bytes <= kEncryptionPacketMaxLength && sbufGetHeadroom(*buf) < kEncryptionPacketNonceSize)
        {
            const bool repair = sbufGetRecalculateChecksum(*buf);
            *buf              = sbufEnsureHeadroom(lineGetBufferPool(l), *buf, kEncryptionPacketNonceSize);
            sbufSetRecalculateChecksum(*buf, repair);
        }
    }
    const encryption_packet_result_t result =
        encode ? encryptionEncodePacket(key, buf) : encryptionDecodePacket(key, *buf);
    if (result != kEncryptionPacketOk)
    {
        if (atomicLogRateLimiterShouldLog(&ts->packet_drop_log_limiter, 1000))
            LOGW("EncryptionServer: dropping packet during %s: %s (input_packet_bytes=%zu, "
                 "protocol_packet_limit_bytes=%u, encryption_overhead_bytes=%u)",
                 encode ? "encryption" : "decryption",
                 encryptionPacketResultName(result),
                 input_bytes,
                 (unsigned) kEncryptionPacketMaxLength,
                 (unsigned) kEncryptionPacketOverhead);
        lineReuseBuffer(l, *buf);
        return false;
    }
    return true;
}

input_result_t encryptionserverPacketUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (packetTransform(t, l, &buf, true))
        tunnelNextUpstreamPayload(t, l, buf);
    return kInputReady;
}

input_result_t encryptionserverPacketDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (packetTransform(t, l, &buf, false))
        tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
