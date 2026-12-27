#pragma once

#include "wwapi.h"

/* Select the destination and prepare local state before next Init. Report
 * refusal with false so the resolver can close the line. Preparation data
 * remains valid through next Init. Consumers must copy what they need later. */
typedef bool (*domainresolver_prepare_fn)(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *user_lstate);
typedef void (*domainresolver_user_lstate_destroy_fn)(tunnel_t *resolver, tunnel_t *owner, line_t *line,
                                                      void *user_lstate);

/* A packet-balanced consumer can inherit either address when selecting a peer.
 * During replay these are the inputs captured with that queued datagram. */
typedef struct domainresolver_datagram_route_s
{
    address_context_t source;
    address_context_t destination;
} domainresolver_datagram_route_t;

/* Prepare owns the selected endpoint through connector Init or cancellation.
 * A mutable packet selector also needs an independent route for each queued input. */
WW_EXPORT void domainresolverPrepareDatagrams(tunnel_t *resolver, line_t *line, address_context_t *initial_destination,
                                              bool capture_routes);
WW_EXPORT const domainresolver_datagram_route_t *domainresolverCurrentDatagramRoute(tunnel_t *resolver, line_t *line);

WW_EXPORT node_t nodeDomainResolverGet(void);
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
 * Line-bound delivery is suppressed on retirement or shutdown. */
WW_EXPORT int domainresolverTunnelResolve(tunnel_t *provider, line_t *line, const char *domain, const char *service,
                                          int socktype, LineDnsResolveFn cb, tunnel_t *callback_tunnel, void *userdata);
/* A successful raw submission always calls cb once, including cancellation
 * before the deferred lookup starts, line death or resolver cleanup.
 * The caller retains its existing request/line reference and settlement rules. */
WW_EXPORT int domainresolverTunnelResolveRaw(tunnel_t *provider, line_t *line, const char *domain, const char *service,
                                             int socktype, dns_resolve_cb cb, void *userdata);
/* Use the request's snapshotted strategy when its destination is independent
 * of the line's mutable destination context. Completion has the raw contract. */
WW_EXPORT int domainresolverTunnelResolveRawWithStrategy(tunnel_t *provider, line_t *line, const char *domain,
                                                         const char *service, int socktype,
                                                         enum domain_strategy strategy, dns_resolve_cb cb,
                                                         void *userdata);
