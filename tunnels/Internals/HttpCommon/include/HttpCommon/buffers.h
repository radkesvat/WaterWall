#pragma once

#include "buffer_pool.h"

/* Use the smallest tier that fits both the frame and the entire chain's
 * required headroom. The worker's medium tier scales with its RAM profile. */
static inline sbuf_t *httpFrameBuffer(buffer_pool_t *pool, size_t length)
{
    return bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
}

/* A generated DATA slice or HTTP chunk often crosses to another line.
 * Avoid multiplying its queued charge by the 32 or 64 KiB medium tier.
 * Preserve the chain's full headroom on either allocation path. */
static inline sbuf_t *httpDataBuffer(buffer_pool_t *pool, size_t length)
{
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    if (length > bufferpoolGetSmallBufferSize(pool) && length < bufferpoolGetMediumBufferSize(pool))
        return sbufCreateWithPadding(length, padding);
    return bufferpoolGetBestFit(pool, length, padding);
}
