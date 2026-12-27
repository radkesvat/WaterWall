#include "structure.h"

#include "loggers/network_logger.h"

void encryptionserverLinestateInitialize(encryptionserver_lstate_t *ls, buffer_pool_t *pool, bool datagram)
{
    ls->datagram = datagram;
    if (! datagram)
        ls->read_stream = bufferstreamCreate(pool, kEncryptionFramePrefixSize);
}

void encryptionserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                    reason;
    encryptionserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->datagram)
        bufferstreamDestroy(&ls->read_stream);

    lineZeroState(ls, sizeof(*ls));
}
