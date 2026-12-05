#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientLinestateInitialize(preconnectclient_lstate_t *ls, preconnectclient_spare_t *spare)
{
    *ls = (preconnectclient_lstate_t){.spare = spare};
}

void preconnectclientLinestateDestroy(preconnectclient_lstate_t *ls)
{
    memoryZeroAligned32(ls, tunnelGetCorrectAlignedLineStateSize(sizeof(preconnectclient_lstate_t)));
}
