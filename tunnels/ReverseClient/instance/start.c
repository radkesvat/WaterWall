#include "structure.h"

void reverseclientTunnelOnStart(tunnel_t *t)
{
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        reverseclientQueueInitialRefill(t, wid);
    }
}
