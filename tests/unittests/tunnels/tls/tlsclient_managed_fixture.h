#pragma once

#include "TlsClient/structure.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_flow_advanced.h"

/* In-memory SSL peers drive handshake bytes explicitly. Initialize the
 * production slot at its normal dispatch point without emitting ClientHello. */
static void tlsFixtureInit(tunnel_t *tls, line_t *line)
{
    tlsclient_tstate_t *ts = tunnelGetState(tls);
    tlsclient_lstate_t *ls = lineGetState(line, tls);
    twfRequire(tlsclientLinestateInitializeWithShaping(ls,
                                                       ts->threadlocal_ssl_contexts[lineGetWID(line)],
                                                       lineGetBufferPool(line),
                                                       NULL,
                                                       0,
                                                       &ts->record_shaping,
                                                       false),
               "failed to initialize TLS fixture line");
    ls->tunnel = tls;
    ls->line   = line;
    tunnelRequireControlInput(tls, line, false, true);
    if (! ts->handshake_takeover_enabled)
        tunnelHoldUpstreamInput(tls, line);
    tunnelNextUpstreamInit(tls, line);
}

static void tlsFixtureWireInit(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static line_t *tlsFixtureOpen(tunnel_t *prev, tunnel_t *tls, tunnel_t *next, SSL_CTX **contexts)
{
    tlsclient_tstate_t *ts       = tunnelGetState(tls);
    ts->threadlocal_ssl_contexts = contexts;
    tls->fnInitU                 = tlsFixtureInit;
    tls->fnPayloadU              = tlsclientTunnelUpstreamPayload;
    tls->fnPayloadD              = tlsclientTunnelDownstreamPayload;
    tls->fnFinishU               = tlsclientTunnelUpstreamFinish;
    tls->fnFinishD               = tlsclientTunnelDownstreamFinish;
    tls->onLineCleanup           = tlsclientCleanup;
    tls->payloadAdmissionU       = &tlsclientPlaintextAdmission;
    tls->onRetryUpstream         = tlsclientWireReady;
    next->fnInitU                = tlsFixtureWireInit;
    tunnel_t *path[]             = {prev, tls, next};
    discard   twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t   *line = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, line);
    return line;
}
