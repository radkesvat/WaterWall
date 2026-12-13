#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

    enum
    {
        kFecHeaderSize = 30,
        kFecLengthSize = 2,
        kFecIpUdpSize  = 20 + 8,
        kFecOverhead   = kFecIpUdpSize + kFecHeaderSize + kFecLengthSize,
    };

    typedef struct fec_options_s
    {
        uint8_t  data;
        uint8_t  parity;
        uint16_t max_payload;
        uint32_t flush_ms;
        uint32_t receive_ms;
        unsigned block_limit;
        size_t   byte_limit;
    } fec_options_t;

    /* Data packets can leave before we know the final size of the block.
     * The first repair packet announces the actual data count. */
    typedef struct fec_header_s
    {
        uint64_t sender;
        uint32_t block;
        uint8_t  actual;   /* Zero for data, positive for parity. */
        uint8_t  index;    /* Parity starts at the configured data count. */
        uint64_t reply_to; /* Server echoes the client sender ID on responses. */
    } fec_header_t;

    static inline unsigned fecParityCount(const fec_options_t *options, unsigned actual)
    {
        return (actual * options->parity + options->data - 1U) / options->data;
    }

    static inline uint16_t fecRead16(const uint8_t *p)
    {
        return (uint16_t) (((uint16_t) p[0] << 8) | p[1]);
    }

    static inline void fecWrite16(uint8_t *p, uint16_t value)
    {
        p[0] = (uint8_t) (value >> 8);
        p[1] = (uint8_t) value;
    }

    void fecWriteHeader(uint8_t *packet, const fec_options_t *options, const fec_header_t *header, uint16_t body_size);
    bool fecReadHeader(const uint8_t *packet, size_t size, const fec_options_t *options, fec_header_t *header);

#ifdef __cplusplus
}
#endif
