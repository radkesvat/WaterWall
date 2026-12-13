/*
 * Covers: tunnels abort router case; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: owning suite registration in tests/cmake/native/; this is a helper/conditional source, not a
 * separate selectable test
 */
/*
 * Router GeoIP lifecycle invariant fixture.
 *
 * Router startup refuses to load a rule table containing geoip conditions without opening the MaxMind database, so
 * evaluating a geoip rule against a closed database is an internal lifecycle violation, not something a peer
 * address can provoke. The MaxMind *lookup* errors that a peer can reach are Category-C and are covered by the
 * failure-injection test instead.
 */
#include "Router/structure.h"

#include "tunnels_abort_runtime_cases.h"

int tunnelsAbortRouterGeoipUnopenedDatabaseCase(void)
{
    router_tstate_t     ts    = {0};
    router_match_ctx_t  mctx  = {.router_state = &ts};
    address_context_t   ctx   = {0};
    router_geoip_code_t code  = {.code = "IR", .negated = true};
    router_match_ip_t   field = {.present = true, .geoip_codes = &code, .geoip_codes_count = 1};
    discard             routerIpConditionMatch(&field, &ctx, &mctx, &mctx.source_geoip);

    return 0;
}

static void acceptForwardedEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

int tunnelsAbortRouterTargetEstCase(void)
{
    // Exercise Router's callback registration. A regression that forwards
    // upstream Est to either branch must return normally and fail this case.
    node_t    node = {.name = (char *) "route", .next = (char *) "default"};
    tunnel_t *t    = routerTunnelCreate(&node);
    if (t == NULL)
    {
        return kAbortCaseAllocationFailed;
    }
    line_t *l = memoryAllocateCacheAlignedZero(sizeof(line_t) + t->lstate_size);
    if (l == NULL)
    {
        t->onDestroy(t, wwLifecycleStartupRollback());
        return kAbortCaseAllocationFailed;
    }
    atomic_init(&l->refc, 1);
    memorySet(l->active_tunnels_mask, 0xFF, sizeof(l->active_tunnels_mask));
    l->alive                  = true;
    l->wid                    = 0;
    router_lstate_t *ls       = lineGetState(l, t);
    tunnel_t         fallback = {.fnEstU = acceptForwardedEst};
    tunnel_t         branch   = {.fnEstU = acceptForwardedEst};
    tunnelBind(t, &fallback);
    tunnelBindDown(t, &branch);
    ls->selected = &branch;
    tunnelUpStreamEst(t, l);

    memoryFreeAligned(l);
    t->onDestroy(t, wwLifecycleStartupRollback());
    return 0;
}
