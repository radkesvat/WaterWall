/*
 * Covers: tlsserver backpressure fixture; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxclient_tlsserver_close_backpressure_unit
 */
#include "TlsServer/structure.h"

#include "../mux/mux_tls_close_backpressure_fixture.h"

/* Observe the actual TLS entry. An intermediate tunnel could accept and
 * forward plaintext while this receiver remained blocked. */
void __real_tlsserverTunnelDownstreamPayload(tunnel_t *tls, line_t *child, sbuf_t *buf);
void __wrap_tlsserverTunnelDownstreamPayload(tunnel_t *tls, line_t *child, sbuf_t *buf);
void __wrap_tlsserverTunnelDownstreamPayload(tunnel_t *tls, line_t *child, sbuf_t *buf)
{
    mxbObservePlaintext(tls, child, buf);
    __real_tlsserverTunnelDownstreamPayload(tls, child, buf);
}

void mxbTlsServerCreate(mxb_fixture_t *fixture)
{
    mxbTlsCreate(fixture, false, tlsserverTunnelCreate);
}

void mxbTlsServerPauseWire(mxb_fixture_t *fixture)
{
    tunnelNextUpstreamPause(fixture->wire, fixture->child);
}

void mxbTlsServerResumeWire(mxb_fixture_t *fixture)
{
    tunnelNextUpstreamResume(fixture->wire, fixture->child);
}

size_t mxbTlsServerShapedBytes(const mxb_fixture_t *fixture)
{
    tlsserver_lstate_t *ls = lineGetState(fixture->child, fixture->tls);
    return tlsrecordshapingOutputQueueBytes(&ls->shaping_output);
}

bool mxbTlsServerProducerPaused(const mxb_fixture_t *fixture)
{
    return ((tlsserver_lstate_t *) lineGetState(fixture->child, fixture->tls))->shaping_producer_paused;
}
