#pragma once

#include "wwapi.h"

enum encryption_algorithm_e
{
    kEncryptionAlgorithmChaCha20Poly1305  = kDvsFirstOption,
    kEncryptionAlgorithmAes256Gcm         = kDvsSecondOption,
    kEncryptionAlgorithmXChaCha20Poly1305 = kDvsThirdOption,
};

enum
{
    kEncryptionTlsHeaderSize          = 5,
    kEncryptionTlsApplicationData     = 0x17,
    kEncryptionTlsVersionMajor        = 0x03,
    kEncryptionTlsVersionMinor        = 0x03,
    kEncryptionNonceSize              = 12,
    kEncryptionTagSize                = 16,
    kEncryptionFramePrefixSize        = kEncryptionTlsHeaderSize + kEncryptionNonceSize,
    kEncryptionFrameOverhead          = kEncryptionFramePrefixSize + kEncryptionTagSize,
    kEncryptionMaxTlsRecordBody       = 16384,
    kEncryptionMaxFramePayload        = kEncryptionMaxTlsRecordBody - kEncryptionNonceSize - kEncryptionTagSize,
    kEncryptionDefaultKdfIterations   = 12000,
    kEncryptionDefaultMaxFramePayload = kEncryptionMaxFramePayload,
    kEncryptionHardMaxFramePayload    = kEncryptionMaxFramePayload,
};

typedef enum encryption_frame_result_e
{
    kEncryptionFrameNeedMore,
    kEncryptionFrameReady,
    kEncryptionFrameInvalid,
} encryption_frame_result_t;

/* All operations are synchronous, ordinary-buffer-only and have no tunnel or
 * line callbacks. The caller owns direction, line lifetime and failure cleanup.
 * Pool access requires the owning worker. */

/* The outer multi-record write owns this batch until it returns, even if Finish
 * clears the borrowed line's pointer to pending during delivery. */
typedef struct encryption_stream_batch_s
{
    buffer_queue_t              pending;
    buffer_budget_t             budget;
    buffer_budget_reservation_t active_cost;
    sbuf_t                     *active;
} encryption_stream_batch_t;

/* Takes the direct input. Only nested plaintext goes through the bounded FIFO. */
void encryptionStreamBatchInit(encryption_stream_batch_t *batch, sbuf_t *input);
/* Transfers one plaintext chunk ready for encoding, or NULL when drained. */
sbuf_t *encryptionStreamBatchTake(encryption_stream_batch_t *batch, buffer_pool_t *pool, uint32_t max_payload);
void    encryptionStreamBatchDestroy(encryption_stream_batch_t *batch, buffer_pool_t *pool);

/* Preserve the nodes' small/large/dedicated frame allocation policy. The pool
 * must advertise at least kEncryptionFramePrefixSize bytes of left padding. */
sbuf_t *encryptionAllocFrameBuffer(buffer_pool_t *pool, uint32_t frame_length);

/* Encode the entire owned plaintext in place, growing tail storage if needed.
 * Requires plaintext length <= kEncryptionHardMaxFramePayload and the advertised
 * left padding. Generates a fresh nonce and authenticates the five-byte header.
 * On every result *buffer is the sole caller-owned allocation; on failure its
 * contents may have changed and must be discarded. Zero plaintext is supported. */
WCRYPTO_MUST_USE wcrypto_status_t encryptionEncodeFrame(uint32_t algorithm, const uint8_t key[32], sbuf_t **buffer);

/* Ready consumes exactly one complete, validated record and transfers it through
 * frame. NeedMore/Invalid consume nothing and leave *frame unchanged. A complete
 * header whose body exceeds the configured limit is Invalid immediately.
 * max_payload must be in [1, kEncryptionHardMaxFramePayload]. */
encryption_frame_result_t encryptionReadFrame(buffer_stream_t *stream, uint32_t max_payload, sbuf_t **frame);

/* A datagram must contain exactly one complete record. A limit of zero permits
 * only a record with empty plaintext. Consumes no buffer. */
bool encryptionDatagramHasFrame(const sbuf_t *datagram, uint32_t max_payload);

/* Requires one complete validated record, as checked by ReadFrame or DatagramHasFrame. On success
 * buffer exposes only plaintext (which can be empty). Ownership never changes;
 * on failure contents may have changed and the caller must discard the buffer. */
WCRYPTO_MUST_USE wcrypto_status_t encryptionDecodeFrame(uint32_t algorithm, const uint8_t key[32], sbuf_t *buffer);
