#include "structure.h"

void ipmanipulatorLinestateInitialize(ipmanipulator_lstate_t *ls)
{
    discard ls;
}

void ipmanipulatorLinestateDestroy(ipmanipulator_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
}
