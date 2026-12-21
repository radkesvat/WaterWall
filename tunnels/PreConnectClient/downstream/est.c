#include "structure.h"

void preconnectclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (spare == NULL)
        return;

    switch (spare->phase)
    {
    case kPreConnectClientSpareConnecting:
        preconnectclientMarkReady(spare);
        return;
    case kPreConnectClientSpareReady:
        return;
    case kPreConnectClientSpareActive:
        tunnelPrevDownstreamEst(t, spare->application);
        return;
    }
}
