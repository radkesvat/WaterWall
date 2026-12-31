#include "ConnectionStripeCommon/stripe.h"
#include "ConnectionStripeServer/interface.h"

static line_t *connectionstripeserverCreateApplication(tunnel_t *t, line_t *lane_zero)
{
    line_t *app = lineCreateForTunnel(t, lineGetWID(lane_zero));
    lineCopyIngressContext(app, lane_zero);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(app), IP_PROTO_TCP);
    return app;
}

tunnel_t *connectionstripeserverTunnelCreate(node_t *node)
{
    tunnel_t *t = connectionstripeCreate(node, kSessionApplication, connectionstripeserverCreateApplication);
    if (! t)
        return NULL;
    t->fnEstD = connectionstripeserverTunnelDownstreamEst;

    tunnel_t *wrapper = pipetunnelCreate(t);
    if (! wrapper)
        t->onDestroy(t, wwLifecycleStartupRollback());
    return wrapper;
}
