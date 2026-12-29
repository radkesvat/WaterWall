#pragma once

#include "wwapi.h"

enum
{
    kVlessVersion    = 0x00,
    kVlessCmdTcp     = 0x01,
    kVlessCmdUdp     = 0x02,
    kVlessAtypIpv4   = 0x01,
    kVlessAtypDomain = 0x02,
    kVlessAtypIpv6   = 0x03,

    /* VLESS v0 request with an empty addons section. */
    kVlessCredentialLen  = 1 + kWwUuidBytesLen,
    kVlessCommandOffset  = kVlessCredentialLen + 1,
    kVlessPortOffset     = kVlessCommandOffset + 1,
    kVlessTypeOffset     = kVlessPortOffset + 2,
    kVlessAddressOffset  = kVlessTypeOffset + 1,
    kVlessIpv4RequestLen = kVlessAddressOffset + 4,
    kVlessIpv6RequestLen = kVlessAddressOffset + 16,
    kVlessDomainOffset   = kVlessAddressOffset + 1,
    kVlessMaxRequestLen  = kVlessDomainOffset + UINT8_MAX,

    kVlessResponseLen    = 2,
    kVlessMaxResponseLen = kVlessResponseLen + UINT8_MAX,
    kVlessUdpHeaderLen   = 2,
    kVlessMaxUdpBody     = UINT16_MAX,
    kVlessMaxUdpFrame    = kVlessUdpHeaderLen + kVlessMaxUdpBody,

    /* Bound decoded datagrams per carrier turn. */
    kVlessUdpBurst = 64
};

typedef enum vless_header_result_e
{
    kVlessHeaderIncomplete,
    kVlessHeaderInvalid,
    kVlessHeaderReady
} vless_header_result_t;

/* Inspect the complete frame before checking output capacity. A partial
 * length or body stays on the cursor so the next fragment can arrive. */
bool                vlessPeekUdpPacket(stream_input_t *stream, uint16_t *length);
WW_MUST_USE sbuf_t *vlessTakeUdpPacket(line_t *line, stream_input_t *stream, uint16_t length);

/* Consumes a size-checked datagram and returns the sole owned framed buffer. */
WW_MUST_USE sbuf_t *vlessPrependUdpHeader(buffer_pool_t *pool, sbuf_t *body);
