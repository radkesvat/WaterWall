#include "wire.h"

#include <string.h>

/* All multibyte fields are big-endian and may start at unaligned addresses. */
static uint32_t read32(const uint8_t *p)
{
    return ((uint32_t) fecRead16(p) << 16) | fecRead16(p + 2);
}

static void write32(uint8_t *p, uint32_t value)
{
    fecWrite16(p, (uint16_t) (value >> 16));
    fecWrite16(p + 2, (uint16_t) value);
}

void fecWriteHeader(uint8_t *packet, const fec_options_t *options, const fec_header_t *header, uint16_t body_size)
{
    memcpy(packet, "WWF1", 4);
    write32(packet + 4, (uint32_t) (header->sender >> 32));
    write32(packet + 8, (uint32_t) header->sender);
    write32(packet + 12, header->block);
    packet[16] = options->data;
    packet[17] = options->parity;
    packet[18] = header->actual;
    packet[19] = header->index;
    fecWrite16(packet + 20, body_size);
    write32(packet + 22, (uint32_t) (header->reply_to >> 32));
    write32(packet + 26, (uint32_t) header->reply_to);
}

bool fecReadHeader(const uint8_t *packet, size_t size, const fec_options_t *options, fec_header_t *header)
{
    /* The peer may use a different send-mtu. Check the protocol bound here. */
    if (size < kFecHeaderSize + kFecLengthSize || size > UINT16_MAX - kFecIpUdpSize || memcmp(packet, "WWF1", 4) != 0 ||
        packet[16] != options->data || packet[17] != options->parity || fecRead16(packet + 20) != size - kFecHeaderSize)
        return false;

    header->sender   = ((uint64_t) read32(packet + 4) << 32) | read32(packet + 8);
    header->reply_to = ((uint64_t) read32(packet + 22) << 32) | read32(packet + 26);
    header->block    = read32(packet + 12);
    header->actual   = packet[18];
    header->index    = packet[19];
    if (header->sender == 0 || header->actual > options->data)
        return false;

    /* Originals and singleton repairs both carry an exact, unpadded length.
     * Validate it before this packet can select a new peer. */
    if (header->actual <= 1 && fecRead16(packet + kFecHeaderSize) != size - kFecHeaderSize - kFecLengthSize)
        return false;
    if (header->actual == 0)
        return header->index < options->data;

    return header->index >= options->data && header->index < options->data + fecParityCount(options, header->actual);
}
