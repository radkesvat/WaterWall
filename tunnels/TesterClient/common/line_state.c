#include "structure.h"

#include "loggers/network_logger.h"

void testerclientLinestateInitialize(testerclient_lstate_t *ls)
{
    *ls = (testerclient_lstate_t) {0};
}

void testerclientLinestateDestroy(testerclient_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
}
