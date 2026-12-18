#include "structure.h"

void usercontrollerTunnelUpStreamEst(tunnel_t *t, line_t *l)
{
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    if (usercontrollerGetLineState(t, l)->phase == kUserControllerOpen)
        tunnelNextUpStreamEst(t, l);
}

void usercontrollerTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    if (! l->is_packet_line || usercontrollerGetLineState(t, l)->phase == kUserControllerOpen)
        tunnelPrevDownStreamEst(t, l);
}
