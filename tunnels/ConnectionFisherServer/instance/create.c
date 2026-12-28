#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *connectionfisherserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(connectionfisherserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->required_input_upstream = kConnectionFisherServerHandshakeLength;
    t->fnFinishU               = connectionfisherserverTunnelUpstreamFinish;
    t->onLineCleanup = connectionfisherserverLinestateDestroy;
    t->fnInitU       = &connectionfisherserverTunnelUpstreamInit;
    t->fnPayloadU    = &connectionfisherserverTunnelUpstreamPayload;

    return t;
}
