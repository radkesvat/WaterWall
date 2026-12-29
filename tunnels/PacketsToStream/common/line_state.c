#include "structure.h"

void packetstostreamLinestateDestroy(packetstostream_lstate_t *ls)
{
    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->recreate_retry);
    assert(! ls->line && ! ls->record && ! tunnelWakePending(&ls->read_wake));
    lineZeroState(ls, sizeof(*ls));
}
