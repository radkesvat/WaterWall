#pragma once

#include "TrojanCommon/protocol.h"

/* Validate an address and the trailing CRLF without consuming any input.
 * A UDP frame also includes a two-byte length before the CRLF. */
socks_address_result_t trojanGatherAddress(stream_input_t *stream, size_t base, size_t trailer,
                                           socks_address_t *target);

/* Keep the entire wire frame on the cursor until the body is complete.
 * Hash just the validated address, before destination rewrites. */
socks_address_result_t trojanPeekUdp(stream_input_t *stream, socks_address_t *target, uint16_t *length, hash_t *hash);
sbuf_t *trojanTakeUdp(line_t *line, stream_input_t *stream, const socks_address_t *target, uint16_t length);
