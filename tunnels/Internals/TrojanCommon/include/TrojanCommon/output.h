#pragma once

#include "TrojanCommon/protocol.h"

/* Convert an endpoint without retaining any routing storage. */
bool trojanAddressFromContext(const address_context_t *ctx, socks_address_t *out);

static inline size_t trojanUdpHeaderLength(const socks_address_t *target)
{
    return socksAddressEncodedLength(target) + kTrojanUdpTrailerLen;
}

/* The caller reserves exactly trojanUdpHeaderLength(target) resident bytes. */
void trojanWriteUdpHeader(uint8_t *header, size_t header_len, const socks_address_t *target, uint16_t body_len);

/* On success *buf_io is the sole owned framed buffer, possibly a replacement.
 * Invalid destinations and oversized bodies leave the input unchanged. */
bool trojanWrapUdpPayload(buffer_pool_t *pool, sbuf_t **buf_io, const address_context_t *target);
