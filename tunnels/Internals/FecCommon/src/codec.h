#pragma once

#include "wire.h"

#ifdef __cplusplus
extern "C"
{
#endif
    typedef struct fec_codec_s   fec_codec_t;
    typedef struct fec_encoder_s fec_encoder_t;
    typedef struct fec_decoder_s fec_decoder_t;

    typedef enum fec_sender_result_e
    {
        kFecSenderCurrent,
        kFecSenderFirst,
        kFecSenderChanged,
        kFecSenderRetired,
    } fec_sender_result_t;

    /* Synchronous staging only. The callback copies the borrowed bytes and must
     * never enter a neighbor. A NULL header denotes a decoded application datagram.
     * When processing an original, stage that original before any repairs. */
    typedef void (*fec_stage_fn)(void *context, const fec_header_t *header, const uint8_t *data, size_t length);

    fec_codec_t *fecCodecCreate(const fec_options_t *options);
    void         fecCodecDestroy(fec_codec_t *codec);

    /* Each direction owns its sender ID. Zero means no sender yet. */
    fec_encoder_t *fecEncoderCreate(fec_codec_t *codec, uint64_t sender);
    void           fecEncoderDestroy(fec_encoder_t *encoder);
    uint64_t       fecEncoderSender(const fec_encoder_t *encoder);
    uint64_t       fecEncoderDeadline(const fec_encoder_t *encoder);
    void fecEncodePacket(fec_encoder_t *encoder, const uint8_t *data, size_t length, uint64_t now, fec_stage_fn stage,
                         void *context);
    void fecEncoderDiscardPending(fec_encoder_t *encoder);
    void fecEncoderFlush(fec_encoder_t *encoder, fec_stage_fn stage, void *context);

    fec_decoder_t      *fecDecoderCreate(fec_codec_t *codec);
    void                fecDecoderDestroy(fec_decoder_t *decoder);
    uint64_t            fecDecoderSender(const fec_decoder_t *decoder);
    fec_sender_result_t fecDecoderSelectSender(fec_decoder_t *decoder, const fec_header_t *header);
    uint64_t            fecDecoderDeadline(const fec_decoder_t *decoder);
    void                fecDecoderExpire(fec_decoder_t *decoder, uint64_t now);
    void fecDecodePacket(fec_decoder_t *decoder, const fec_header_t *header, const uint8_t *body, size_t size,
                         uint64_t now, fec_stage_fn stage, void *context);
#ifdef __cplusplus
}
#endif
