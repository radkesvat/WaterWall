#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *connectionfisherserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(connectionfisherserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &connectionfisherserverTunnelUpStreamInit;
    t->fnFinU     = &connectionfisherserverTunnelUpStreamFinish;
    t->fnPayloadU = &connectionfisherserverTunnelUpStreamPayload;
    t->fnPauseU   = &connectionfisherserverTunnelUpStreamPause;
    t->fnResumeU  = &connectionfisherserverTunnelUpStreamResume;
    t->fnFinD     = &connectionfisherserverTunnelDownStreamFinish;

    return t;
}
