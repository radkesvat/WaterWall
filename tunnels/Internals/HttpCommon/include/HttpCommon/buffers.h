#pragma once

#include "buffer_pool.h"

/* Use the smallest tier that fits both the frame and the entire chain's
 * required headroom. The worker's medium tier scales with its RAM profile. */
static inline sbuf_t *httpFrameBuffer(buffer_pool_t *pool, size_t length)
{
    return bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
}
