#include "structure.h"

#include "loggers/network_logger.h"

void templateLinestateInitialize(template_lstate_t *ls)
{
    discard ls;
}

void templateLinestateDestroy(tunnel_t *t, line_t *l)
{
    lineZeroState(lineGetState(l, t), sizeof(template_lstate_t));
}
