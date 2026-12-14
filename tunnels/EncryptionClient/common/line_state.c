#include "structure.h"

#include "loggers/network_logger.h"

void encryptionclientLinestateInitialize(encryptionclient_lstate_t *ls, buffer_pool_t *pool, bool datagram)
{
    ls->datagram       = datagram;
    ls->pending_encode = NULL;
    if (! datagram)
        ls->read_stream = bufferstreamCreate(pool, kEncryptionFramePrefixSize);
}

void encryptionclientLinestateDestroy(encryptionclient_lstate_t *ls)
{
    if (! ls->datagram)
        bufferstreamDestroy(&ls->read_stream);

    lineZeroState(ls, sizeof(*ls));
}
