#pragma once

#include "wwapi.h"

/* Select the destination and prepare local state before next Init. Report
 * refusal with false so the resolver can close the line. Preparation data
 * remains valid through next Init. Consumers must copy what they need later. */
typedef bool (*domainresolver_prepare_fn)(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *user_lstate);
typedef void (*domainresolver_user_lstate_destroy_fn)(tunnel_t *resolver, tunnel_t *owner, line_t *line,
                                                      void *user_lstate);

/* A UDP prepare hook may register its entire destination list instead of
 * resolving the logical line destination. The hook owns the array and names
 * through Init or cancellation. Each entry supplies its own strategy and
 * port. Entries still unresolved on handoff are unusable on this line. */
WW_EXPORT void domainresolverPrepareEndpoints(tunnel_t *resolver, line_t *line, address_context_t *endpoints,
                                              uint32_t count);

static inline bool domainresolverEndpointUsable(const address_context_t *endpoint)
{
    return addresscontextHasPort(endpoint) && addresscontextGetSockAddrFamily(endpoint) != AF_UNSPEC &&
           ! ipAddrIsAny(&endpoint->ip_address);
}

WW_EXPORT node_t nodeDomainResolverGet(void);

/* The owner embeds a zeroed descriptor for its private preparation hop.
 * The child owns a copy of the policy settings. On failure it is empty.
 * Set role-specific options on child->instance before describing topology. */
WW_MUST_USE WW_EXPORT bool domainresolverCreateChild(node_t *child, const node_t *owner, const dns_policy_t *policy);
WW_EXPORT void             domainresolverDestroyChild(node_t *child);

WW_EXPORT void   domainresolverTunnelUseLineStrategy(tunnel_t *t, bool enabled);
WW_EXPORT void   domainresolverTunnelAllowMissingDestination(tunnel_t *t, bool enabled);
WW_EXPORT void   domainresolverTunnelSetPrepareHook(tunnel_t *t, tunnel_t *owner, uint32_t user_lstate_size,
                                                    domainresolver_prepare_fn             prepare,
                                                    domainresolver_user_lstate_destroy_fn destroy);
WW_EXPORT void  *domainresolverTunnelGetUserLineState(tunnel_t *t, line_t *l);

/* Describe the resolver as the owner's ordinary inlet or as an independent
 * DNS provider. A NULL shared entry requires explicit dns-next in chain mode. */
WW_MUST_USE WW_EXPORT bool domainresolverDescribeEmbedded(topology_t *graph, tunnel_t *resolver, tunnel_t *owner,
                                                          tunnel_t *shared_entry);

/* A private helper keeps destination preparation but borrows this provider.
 * Configure before chaining; only the provider owns channels and DNS branches. */
WW_EXPORT void                 domainresolverTunnelSetProvider(tunnel_t *helper, tunnel_t *provider);
WW_EXPORT bool                 domainresolverTunnelResolutionEnabled(tunnel_t *resolver);
WW_EXPORT enum domain_strategy domainresolverTunnelStrategy(tunnel_t *resolver);
/* Custom channels may submit on a later owner turn. Domain and service are copied.
 * A non-success return leaves settlement with the caller and never calls cb.
 * Normal-line results enter the callback tunnel's protected slot. Keep
 * userdata valid until delivery or retirement, even for cache hits.
 * Line-bound delivery is suppressed on retirement or shutdown. */
WW_EXPORT int domainresolverTunnelResolve(tunnel_t *provider, line_t *line, const char *domain, const char *service,
                                          int socktype, LineDnsResolveFn cb, tunnel_t *callback_tunnel, void *userdata);
