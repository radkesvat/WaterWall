#include "structure.h"

sbuf_t *reverseserverCreateActivation(const reverseserver_tstate_t *ts, line_t *reverse_line)
{
    const uint32_t length     = fastRandRange32(ts->activation_min_size, ts->activation_max_size);
    buffer_pool_t *pool       = lineGetBufferPool(reverse_line);
    sbuf_t        *activation = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    getRandomBytes(sbufGetMutablePtr(activation), length);
    reverseActivationWriteSize(sbufGetMutablePtr(activation), length);
    sbufSetLength(activation, length);
    return activation;
}
