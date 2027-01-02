#include "codec_internal.h"

ReedSolomon &fec_codec_s::matrix(unsigned data)
{
    if (data == options.data)
    {
        if (! fullReady)
        {
            full      = ReedSolomon::New(data, options.parity);
            fullReady = true;
        }
        return full;
    }
    if (shortCount != data)
    {
        shortened  = ReedSolomon::New(data, fecParityCount(&options, data));
        shortCount = data;
    }
    return shortened;
}

struct fec_encoder_s
{
    fec_codec_t *codec;
    uint64_t     sender;
    uint32_t     block    = 0;
    uint64_t     deadline = 0;
    FecRows      rows;
};

extern "C" fec_codec_t *fecCodecCreate(const fec_options_t *options)
{
    auto *codec    = fecCreate<fec_codec_t>();
    codec->options = *options;
    return codec;
}

extern "C" void fecCodecDestroy(fec_codec_t *codec)
{
    fecDestroy(codec);
}

extern "C" fec_encoder_t *fecEncoderCreate(fec_codec_t *codec, uint64_t sender)
{
    auto *encoder   = fecCreate<fec_encoder_t>();
    encoder->codec  = codec;
    encoder->sender = sender;
    return encoder;
}

extern "C" void fecEncoderDestroy(fec_encoder_t *encoder)
{
    fecDestroy(encoder);
}

extern "C" uint64_t fecEncoderSender(const fec_encoder_t *encoder)
{
    return encoder ? encoder->sender : 0;
}

extern "C" uint64_t fecEncoderDeadline(const fec_encoder_t *encoder)
{
    return encoder ? encoder->deadline : 0;
}

extern "C" void fecEncoderDiscardPending(fec_encoder_t *encoder)
{
    if (encoder && ! encoder->rows.empty())
    {
        encoder->rows.clear();
        ++encoder->block;
        encoder->deadline = 0;
    }
}

static void buildParity(fec_encoder_t &encoder, unsigned count, unsigned parity)
{
    auto  &rows  = encoder.rows;
    size_t width = 0;
    for (const auto &row : rows)
        width = std::max(width, row->size());
    for (auto &row : rows)
        row->resize(width, 0);
    for (unsigned i = 0; i < parity; ++i)
        rows.push_back(fecMakeShared<FecVector<byte>>(width));
    encoder.codec->matrix(count).Encode(rows);
}

extern "C" void fecEncoderFlush(fec_encoder_t *encoder, fec_stage_fn stage, void *context)
{
    const auto &rows = encoder->rows;
    if (rows.empty())
        return;

    const auto    &options = encoder->codec->options;
    const auto     count   = static_cast<uint8_t>(rows.size());
    const unsigned parity  = fecParityCount(&options, count);
    try
    {
        /* A one-column systematic matrix repeats its only data row. */
        if (count > 1)
            buildParity(*encoder, count, parity);
        for (unsigned i = 0; i < parity; ++i)
        {
            const fec_header_t header{
                encoder->sender, encoder->block, count, static_cast<uint8_t>(options.data + i), 0};
            const auto &row = rows[count == 1 ? 0 : count + i];
            stage(context, &header, row->data(), row->size());
        }
    }
    catch (const std::bad_alloc &)
    {
        abortProgramNow(1);
    }
    catch (const std::exception &)
    {
        /* Originals were already staged. Never mix a failed block with the next one. */
    }
    fecEncoderDiscardPending(encoder);
}

extern "C" void fecEncodePacket(fec_encoder_t *encoder, const uint8_t *data, size_t length, uint64_t now,
                                fec_stage_fn stage, void *context)
{
    const auto &options = encoder->codec->options;
    assert(length <= options.max_payload);
    auto &rows = encoder->rows;
    if (rows.empty())
        encoder->deadline = fecDeadline(now, options.flush_ms);

    /* Coding the length along with the payload distinguishes zero padding
     * from real trailing zeroes, including a zero-length UDP datagram. */
    auto row = fecMakeShared<FecVector<byte>>(length + kFecLengthSize);
    fecWrite16(row->data(), static_cast<uint16_t>(length));
    std::copy_n(data, length, row->begin() + kFecLengthSize);
    const fec_header_t header{encoder->sender, encoder->block, 0, static_cast<uint8_t>(rows.size()), 0};
    rows.push_back(row);
    stage(context, &header, row->data(), row->size());
    if (rows.size() == options.data)
        fecEncoderFlush(encoder, stage, context);
}
