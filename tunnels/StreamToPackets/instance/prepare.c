#include "structure.h"

void streamtopacketsTunnelOnPrepare(tunnel_t *t)
{
    discard packettunnelQueueInit(t, NULL);
}
