#include "structure.h"

void testerserverLinestateDestroy(testerserver_lstate_t *ls)
{
    bufferqueueDestroy(&ls->response_queue);
    lineZeroState(ls, sizeof(*ls));
}
