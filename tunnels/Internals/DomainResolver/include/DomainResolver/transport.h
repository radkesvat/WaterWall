#pragma once

#include "wwapi.h"

typedef struct domainresolver_transport_s domainresolver_transport_t;

/* Exactly one callback is supplied. Raw callers retain their own line guards. */
typedef struct domainresolver_query_s
{
    const char      *domain, *service;
    int              socktype, family;
    LineDnsResolveFn on_line;
    tunnel_t        *tunnel;
    dns_resolve_cb   raw;
    void            *userdata;
} domainresolver_query_t;

domainresolver_transport_t *domainresolverTransportCreate(tunnel_t *owner, tunnel_t *egress, wid_t wid,
                                                          const asyncdns_options_t *options);
int                         domainresolverTransportResolve(domainresolver_transport_t *transport, line_t *line,
                                                           const domainresolver_query_t *query);
void                        domainresolverTransportQuiesce(domainresolver_transport_t *transport);
void                        domainresolverTransportDestroy(domainresolver_transport_t *transport);

/* These callbacks require the line's published DNS transport slot on its owner worker. */
void domainresolverTransportEst(tunnel_t *owner, line_t *line);
void domainresolverTransportCleanup(tunnel_t *owner, line_t *line, line_cleanup_reason_t reason);
void domainresolverTransportPayload(tunnel_t *owner, line_t *line, sbuf_t *buf);
void domainresolverTransportPause(tunnel_t *owner, line_t *line);
void domainresolverTransportResume(tunnel_t *owner, line_t *line);
