#pragma once

#include "wire.h"
#include "wwapi.h"

enum
{
    kAuthenticationBrotliFlag           = 0x80,
    kAuthenticationBrotliMaxBytes       = 1024U * 1024U,
    kAuthenticationBrotliDefaultMinimum = 1024U
};

bool authenticationCodecReadSettings(const cJSON *settings, bool *enabled, uint32_t *minimum);

/* A standalone compressed frame retains its correlation and carries one
 * big-endian original data length before the independent Brotli stream. */
static inline bool authenticationCodecFlagged(uint8_t type)
{
    return type != kAuthenticationResponseTypeError && (type & kAuthenticationBrotliFlag) != 0;
}

/* Senders pass an owned, fully framed envelope after releasing state locks.
 * Raw fallback leaves the original message and its padding intact. */
void authenticationCodecEncode(sbuf_t *message, uint32_t envelope_size, uint32_t minimum);

/* Receivers authenticate before calling. Payload starts at the frame type,
 * after the envelope. Success replaces the input with an owned raw frame.
 * On refusal the caller still owns the untouched input. */
bool authenticationCodecDecode(buffer_pool_t *pool, sbuf_t **payload, bool request);
