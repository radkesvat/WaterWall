#pragma once

#include "TlsServer/structure.h"
#include "fixtures/managed_lines.h"

/* In-memory TLS server with a real protected path and optional alternate.
 * Keep node contexts alive until the observed line and chain are released. */
static line_t *tlsServerFixtureOpen(tunnel_t *prev, tunnel_t *tls, tunnel_t *next, tunnel_t *cover, SSL_CTX **contexts)
{
    tlsserver_tstate_t *ts       = tunnelGetState(tls);
    ts->threadlocal_ssl_contexts = contexts;
    tls->fnInitU                 = tlsserverTunnelUpstreamInit;
    tls->fnPayloadU              = tlsserverTunnelUpstreamPayload;
    tls->fnPayloadD              = tlsserverTunnelDownstreamPayload;
    tls->fnFinishU               = tlsserverTunnelUpstreamFinish;
    tls->onLineCleanup           = tlsserverCleanup;
    tls->fnFinishD               = tlsserverTunnelDownstreamFinish;
    tls->fnEstD                  = tlsserverTunnelDownstreamEst;
    tls->fnPauseD                = tlsserverTunnelDownstreamPause;
    tls->fnResumeD               = tlsserverTunnelDownstreamResume;
    tls->fnPauseU                = tlsserverTunnelUpstreamPause;
    tls->fnResumeU               = tlsserverTunnelUpstreamResume;

    tunnel_t *path[] = {prev, tls, next, cover};
    discard   twfChainCreate(path, cover == NULL ? 3 : ARRAY_SIZE(path), false);
    line_t   *line = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, line);
    return line;
}
