#include "structure.h"

#include "modules/network/network.h"

void routerLinestateInitialize(router_lstate_t *ls, const address_context_t *dest)
{
    const uint8_t offer = routerNetworkOffer(dest);

    *ls = (router_lstate_t) {
        .network_offer       = offer,
        .preserve_deliveries = (offer & kRouterNetworkUdp) != 0,
    };
    routerinputInit(&ls->input);
}

void routerLinestateDestroy(line_t *l, router_lstate_t *ls)
{
    routerinputDestroy(&ls->input, l);
    lineZeroState(ls, sizeof(*ls));
}

void routerCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    routerLinestateDestroy(l, lineGetState(l, t));
}
