#include "structure.h"

#include "loggers/network_logger.h"

void routerTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    router_tstate_t *ts = tunnelGetState(t);
    router_lstate_t *ls = lineGetState(l, t);

    address_context_t *dest = lineGetDestinationAddressContext(l);
    routerLinestateInitialize(ls, dest);
    if (ls->network_offer == 0)
    {
        tunnelLogTransportRequirement(t, dest, "a valid network for routing");
        tunnelCloseFrom(t, l, routerCleanup);
        return;
    }
    addresscontextClearDetectedProtocols(dest);

    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = l,
        .line_state   = ls,
    };
    const router_match_t match = routerClassifyDuringInit(ts, &mctx);
    if (match.result == kRouterClassifyNeedMore)
    {
        return;
    }
    if (match.result == kRouterClassifyError)
    {
        LOGE("Router: static rule evaluation failed during Init, closing this line");
        tunnelCloseFrom(t, l, routerCleanup);
        return;
    }

    routerCommitRoute(t, l, ls, match);
}
