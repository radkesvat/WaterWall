#include "structure.h"

#include "loggers/network_logger.h"

void packetstostreamLinestateInitialize(packetstostream_lstate_t *ls, buffer_pool_t *pool)
{
    *ls = (packetstostream_lstate_t) {.line             = NULL,
                                      .read_stream      = bufferstreamCreate(pool, 0),
                                      .ping_sent_at_us  = 0,
                                      .pong_deadline_us = 0,
                                      .paused           = false,
                                      .awaiting_pong    = false,
                                      .recreation       = kPacketsToStreamRecreationIdle};
    ipv4streamInputInit(&ls->read_input);
}

void packetstostreamLinestateDestroy(packetstostream_lstate_t *ls)
{
    if (ls->read_stream.pool != NULL)
    {
        ipv4streamInputDestroy(&ls->read_input);
        bufferstreamDestroy(&ls->read_stream);
    }

    memoryZeroAligned32(ls, tunnelGetCorrectAlignedLineStateSize(sizeof(packetstostream_lstate_t)));
}
