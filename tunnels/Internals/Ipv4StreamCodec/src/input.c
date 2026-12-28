#include "Ipv4StreamCodec/input.h"

stream_input_t *ipv4streamBeginRead(input_t *input, sbuf_t **record, buffer_pool_t *pool)
{
    stream_input_t *stream = inputStream(input);
    if (stream)
    {
        assert(! *record);
        streamDiscardEmpty(stream);
    }
    else if (inputHasItem(input))
    {
        assert(! *record);
        if (! inputLength(input) || inputLength(input) > UINT16_MAX)
        {
            inputDrop(input);
            return NULL;
        }
        sbuf_t *buf = inputTake(input);
        // Keep a single bounded datagram while publishing its inner packets.
        // A short datagram can arrive in an oversized backing allocation.
        const uint16_t    padding = bufferpoolGetLargeBufferPadding(pool);
        buffer_pool_fit_t fit;
        if (bufferpoolQueryBestFit(pool, sbufGetLength(buf), padding, &fit) &&
            sbufGetQueueCharge(buf) > fit.allocation_charge)
        {
            sbuf_t *copy = bufferpoolGetBestFit(pool, sbufGetLength(buf), padding);
            sbufMoveTo(copy, buf, sbufGetLength(buf));
            bufferpoolReuseBuffer(pool, buf);
            buf = copy;
        }
        *record = buf;
    }
    return stream;
}

sbuf_t *ipv4streamReadRecord(sbuf_t **record, buffer_pool_t *pool)
{
    sbuf_t *buf = *record;
    if (! buf)
        return NULL;
    assert(! sbufIsSplice(buf));
    while (sbufGetLength(buf) >= IP_HLEN)
    {
        const size_t window = min(sbufGetLength(buf), (size_t) kIpv4StreamScanWindow);
        uint16_t     length;
        const size_t skip = ipv4streamScan(sbufGetRawPtr(buf), window, &length);
        if (skip)
        {
            sbufShiftRight(buf, skip);
            continue;
        }
        if (sbufGetLength(buf) < length)
            break;
        const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
        if (sbufGetLength(buf) == length && sbufGetHeadroom(buf) >= padding)
        {
            *record = NULL;
            return buf;
        }
        sbuf_t *packet = bufferpoolGetBestFit(pool, length, padding);
        sbufMoveTo(packet, buf, length);
        if (! sbufGetLength(buf))
        {
            *record = NULL;
            bufferpoolReuseBuffer(pool, buf);
        }
        return packet;
    }

    *record = NULL;
    bufferpoolReuseBuffer(pool, buf);
    return NULL;
}
