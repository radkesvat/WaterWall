#include "structure.h"

void preconnectclientTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (spare == NULL)
        return;

    lineMarkEstablished(l);
    switch (spare->phase)
    {
    case kPreConnectClientSpareConnecting:
        preconnectclientMarkReady(spare);
        return;
    case kPreConnectClientSpareReady:
        return;
    case kPreConnectClientSpareActive:
        tunnelPrevDownStreamEst(t, spare->application);
        return;
    }
}
