#include "structure.h"

void headerclientLinestateDestroy(headerclient_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
}
