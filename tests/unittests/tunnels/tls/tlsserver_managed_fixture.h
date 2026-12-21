#pragma once

#include "TlsServer/structure.h"
#include "fixtures/managed_lines.h"

/* In-memory TLS server with a real protected path and optional alternate.
 * Keep node contexts alive until the observed line and chain are released. */
static line_t *tlsServerFixtureOpen(tunnel_t *prev, tunnel_t *tls, tunnel_t *next, tunnel_t *cover, SSL_CTX **contexts)
{
    tlsserver_tstate_t *ts       = tunnelGetState(tls);
    ts->threadlocal_ssl_contexts = contexts;
    tls->fnInitU                 = tlsserverTunnelUpStreamInit;
    tls->fnPayloadU              = tlsserverTunnelUpStreamPayload;
    tls->fnPayloadD              = tlsserverTunnelDownStreamPayload;
    tls->fnFinU                  = tlsserverTunnelUpStreamFinish;
    tls->fnFinD                  = tlsserverTunnelDownStreamFinish;
    tls->fnEstD                  = tlsserverTunnelDownStreamEst;
    tls->fnPauseD                = tlsserverTunnelDownStreamPause;
    tls->fnResumeD               = tlsserverTunnelDownStreamResume;
    tls->fnPauseU                = tlsserverTunnelUpStreamPause;
    tls->fnResumeU               = tlsserverTunnelUpStreamResume;

    tunnel_t *path[] = {prev, tls, next, cover};
    discard   twfChainCreate(path, cover == NULL ? 3 : ARRAY_SIZE(path), false);
    line_t   *line = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpStreamInit(prev, line);
    return line;
}
