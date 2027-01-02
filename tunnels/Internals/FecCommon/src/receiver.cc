#include "codec_internal.h"

#include <array>
#include <bitset>

namespace
{
constexpr size_t historySize = 64;

/* Keep duplicate history after dropping the much larger repair data. */
struct History
{
    std::bitset<255> seen;
    uint16_t         width  = 0;
    uint8_t          actual = 0;
    bool             closed = false;
};

struct Block
{
    uint32_t number;
    uint64_t deadline;
    FecRows  rows;
    size_t   bytes       = 0;
    size_t   width       = 0;
    unsigned highestData = 0; /* Highest original index plus one. */
    unsigned actual      = 0; /* Announced by parity, never inferred from packet order. */

    bool accepts(const fec_header_t &header, size_t size) const
    {
        if (header.actual == 0)
            return actual == 0 || (header.index < actual && size <= width);
        if (actual != 0)
            return actual == header.actual && size == width;
        return header.actual >= highestData && size >= width;
    }
};
} // namespace

struct fec_decoder_s
{
    fec_codec_t                     *codec;
    uint64_t                         sender = 0;
    std::array<uint64_t, 8>          retired{};
    size_t                           nextRetired = 0;
    uint32_t                         newest      = 0;
    std::array<History, historySize> history{};
    FecVector<Block>                 pending; /* Arrival order. Deadlines never move. */
    size_t                           bytes = 0;

    History &record(uint32_t number) { return history[number % historySize]; }
    bool     selectBlock(const fec_header_t &header);
    void     release(Block *block);
    Block   &open(uint32_t number, uint64_t now);
};

extern "C" uint64_t fecDecoderSender(const fec_decoder_t *decoder)
{
    return decoder ? decoder->sender : 0;
}

extern "C" fec_sender_result_t fecDecoderSelectSender(fec_decoder_t *decoder, const fec_header_t *header)
{
    if (header->sender == decoder->sender)
        return kFecSenderCurrent;

    auto &retired = decoder->retired;
    if (std::find(retired.begin(), retired.end(), header->sender) != retired.end())
        return kFecSenderRetired;

    const bool first = decoder->sender == 0;
    if (! first)
    {
        retired[decoder->nextRetired] = decoder->sender;
        decoder->nextRetired          = (decoder->nextRetired + 1) % retired.size();
        decoder->history.fill({});
        decoder->pending.clear();
        decoder->bytes = 0;
    }
    decoder->sender = header->sender;
    decoder->newest = header->block;
    return first ? kFecSenderFirst : kFecSenderChanged;
}

/* An unsigned distance below half the sequence space advances the window.
 * This handles 32-bit wrap and never sorts a wrapped sequence numerically. */
bool fec_decoder_s::selectBlock(const fec_header_t &header)
{
    const uint32_t ahead = header.block - newest;
    if (ahead == 0 || ahead >= 0x80000000U)
        return newest - header.block < historySize;

    for (size_t i = pending.size(); i > 0; --i)
    {
        Block &block = pending[i - 1];
        if (header.block - block.number >= historySize)
            release(&block);
    }
    if (ahead >= historySize)
        history.fill({});
    else
        for (uint32_t i = 1; i <= ahead; ++i)
            record(newest + i) = {};
    newest = header.block;
    return true;
}

void fec_decoder_s::release(Block *block)
{
    /* A late original must still fit the geometry announced by parity. */
    History &history = record(block->number);
    history.closed   = true;
    history.actual   = static_cast<uint8_t>(block->actual);
    history.width    = static_cast<uint16_t>(block->width);
    bytes -= block->bytes;
    pending.erase(pending.begin() + (block - pending.data()));
}

Block &fec_decoder_s::open(uint32_t number, uint64_t now)
{
    for (auto &block : pending)
        if (block.number == number)
            return block;

    const auto &options = codec->options;
    if (pending.size() >= options.block_limit)
        release(&pending.front());
    pending.push_back({number, fecDeadline(now, options.receive_ms), FecRows(options.data + options.parity)});
    return pending.back();
}

extern "C" fec_decoder_t *fecDecoderCreate(fec_codec_t *codec)
{
    auto *decoder  = fecCreate<fec_decoder_t>();
    decoder->codec = codec;
    return decoder;
}

extern "C" void fecDecoderDestroy(fec_decoder_t *decoder)
{
    fecDestroy(decoder);
}

extern "C" uint64_t fecDecoderDeadline(const fec_decoder_t *decoder)
{
    return decoder && ! decoder->pending.empty() ? decoder->pending.front().deadline : 0;
}

extern "C" void fecDecoderExpire(fec_decoder_t *decoder, uint64_t now)
{
    while (! decoder->pending.empty() && decoder->pending.front().deadline <= now)
        decoder->release(&decoder->pending.front());
}

static void repair(fec_codec_t &codec, Block &block, History &history, fec_stage_fn stage, void *context)
{
    const unsigned data   = block.actual;
    const unsigned parity = fecParityCount(&codec.options, data);
    /* A shortened block has fewer data rows. Wire indices still reserve the
     * entire configured data range, so compact parity before decoding. */
    FecRows rows(data + parity);
    for (unsigned i = 0; i < data; ++i)
    {
        rows[i] = std::move(block.rows[i]);
        if (rows[i])
            rows[i]->resize(block.width, 0);
    }
    for (unsigned i = 0; i < parity; ++i)
        rows[data + i] = std::move(block.rows[codec.options.data + i]);

    try
    {
        codec.matrix(data).ReconstructData(rows);
    }
    catch (const std::bad_alloc &)
    {
        abortProgramNow(1);
    }
    catch (const std::exception &)
    {
        return;
    }
    for (unsigned i = 0; i < data; ++i)
    {
        if (history.seen[i])
            continue;
        const auto  *body   = rows[i]->data();
        const size_t length = fecRead16(body);
        if (length <= block.width - kFecLengthSize)
        {
            history.seen.set(i);
            stage(context, nullptr, body + kFecLengthSize, length);
        }
    }
}

extern "C" void fecDecodePacket(fec_decoder_t *decoder, const fec_header_t *header, const uint8_t *body, size_t size,
                                uint64_t now, fec_stage_fn stage, void *context)
{
    if (! decoder->selectBlock(*header))
        return;

    History &history = decoder->record(header->block);
    if (history.seen[header->index])
        return;

    /* After timeout or eviction, new originals are still useful. Never reopen
     * the repair window or deliver an original we already reconstructed. */
    if (history.closed)
    {
        if (header->actual == 0 && (! history.actual || (header->index < history.actual && size <= history.width)))
        {
            history.seen.set(header->index);
            stage(context, nullptr, body + kFecLengthSize, size - kFecLengthSize);
        }
        return;
    }

    /* Singleton parity is a byte-for-byte copy of the coded original. */
    if (header->actual == 1 && history.seen.none())
    {
        history.seen.set(0);
        history.closed = true;
        history.actual = 1;
        history.width  = static_cast<uint16_t>(size);
        stage(context, nullptr, body + kFecLengthSize, size - kFecLengthSize);
        return;
    }

    Block &block = decoder->open(header->block, now);
    if (! block.accepts(*header, size))
        return;
    const auto &options = decoder->codec->options;
    history.seen.set(header->index);
    if (header->actual == 0)
    {
        block.highestData = std::max(block.highestData, header->index + 1U);
        stage(context, nullptr, body + kFecLengthSize, size - kFecLengthSize);
    }
    else
        block.actual = header->actual;
    block.width = std::max(block.width, size);

    const unsigned required = block.actual ? block.actual : options.data;
    /* A shortened block may already have every original when parity
     * first tells us its size. Close it immediately and release its timer. */
    const size_t seen = history.seen.count();
    if (seen > required || (seen == required && ! block.actual) || size > options.byte_limit - decoder->bytes)
    {
        decoder->release(&block);
        return;
    }
    block.rows[header->index] = fecMakeShared<FecVector<byte>>(body, body + size);
    block.bytes += size;
    decoder->bytes += size;
    if (seen == required)
    {
        repair(*decoder->codec, block, history, stage, context);
        decoder->release(&block);
    }
}
