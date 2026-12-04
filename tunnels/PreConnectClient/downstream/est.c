#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    preconnectclient_spare_t *spare = ((preconnectclient_lstate_t *) lineGetState(l, t))->spare;

    lineMarkEstablished(l);
    switch (spare->phase)
    {
    case kPreConnectClientSpareConnecting:
        preconnectclientMarkReady(spare);
        return;
    case kPreConnectClientSpareReady:
        return;
    case kPreConnectClientSpareActive:
        tunnelPrevDownStreamEst(t, spare->d);
        return;
    }
}
