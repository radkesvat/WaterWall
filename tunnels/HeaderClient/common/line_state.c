#include "structure.h"

void headerclientLinestateDestroy(tunnel_t *t, line_t *l)
{
    if (t->lstate_size != 0)
        lineZeroState(lineGetState(l, t), sizeof(headerclient_lstate_t));
}
