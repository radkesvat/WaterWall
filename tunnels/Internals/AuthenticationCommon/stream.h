#pragma once

#include "wwapi.h"

/* Only an incomplete suffix is retained. One delivery can contain several
 * complete messages, and a response always reverses through dispatch. */
enum
{
    kAuthenticationStreamChargeLimit = 32U * 1024U * 1024U
};

/* Copy once instead of repeatedly growing/merging a fragmented large message.
 * The caller has bounded bytes by the authentication wire/retention limits. */
static inline sbuf_t *authenticationStreamCopyExact(buffer_stream_t *stream, uint32_t bytes)
{
    sbuf_t *result = bufferpoolGetBestFit(stream->pool, bytes, bufferpoolGetSmallBufferPadding(stream->pool));
    bufferstreamMoveExactBytesTo(stream, result, bytes);
    return result;
}

static inline sbuf_t *authenticationStreamReadExact(buffer_stream_t *stream, uint32_t bytes)
{
    assert(bytes != 0 && bytes <= bufferstreamGetLength(stream));
    if (bufferstreamGetHeadLength(stream) >= bytes)
        return bufferstreamReadExact(stream, bytes);
    return authenticationStreamCopyExact(stream, bytes);
}

/* Parsing consumed every complete message, so only one incomplete message can
 * remain. Fragment count and pool tier must not turn it into an oversized one. */
static inline void authenticationStreamCompactIncompleteBounded(buffer_stream_t *stream, uint32_t max_message,
                                                                size_t charge_limit)
{
    const size_t bytes = bufferstreamGetLength(stream);
    assert(bytes < max_message);
    discard max_message;
    if (bytes != 0 && bufferstreamGetCharge(stream) > charge_limit)
    {
        sbuf_t *compact = authenticationStreamCopyExact(stream, (uint32_t) bytes);
        bufferstreamPush(stream, compact);
    }
    assert(bufferstreamGetCharge(stream) <= charge_limit);
}

static inline void authenticationStreamCompactIncomplete(buffer_stream_t *stream, uint32_t max_message)
{
    authenticationStreamCompactIncompleteBounded(stream, max_message, kAuthenticationStreamChargeLimit);
}
