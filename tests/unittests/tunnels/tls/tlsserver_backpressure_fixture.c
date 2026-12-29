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
#include "tunnel_flow_advanced.h"

#include "../mux/mux_tls_close_backpressure_fixture.h"

/* Observe the actual TLS entry. An intermediate tunnel could accept and
 * forward plaintext while this receiver remained blocked. */
input_result_t __real_tlsserverTunnelDownstreamPayload(tunnel_t *tls, line_t *child, input_t *input);
input_result_t __wrap_tlsserverTunnelDownstreamPayload(tunnel_t *tls, line_t *child, input_t *input);
input_result_t __wrap_tlsserverTunnelDownstreamPayload(tunnel_t *tls, line_t *child, input_t *input)
{
    mxbObservePlaintext(tls, child, streamArrival(inputStream(input)));
    return __real_tlsserverTunnelDownstreamPayload(tls, child, input);
}

void mxbTlsServerCreate(mxb_fixture_t *fixture)
{
    mxbTlsCreate(fixture, false, tlsserverTunnelCreate);
}

void mxbTlsServerPauseWire(mxb_fixture_t *fixture)
{
    tunnelHoldPressure(fixture->wire, fixture->child, false);
}

void mxbTlsServerResumeWire(mxb_fixture_t *fixture)
{
    tunnelReleaseInput(fixture->wire, fixture->child, false);
}

size_t mxbTlsServerShapedBytes(const mxb_fixture_t *fixture)
{
    tlsserver_lstate_t *ls = lineGetState(fixture->child, fixture->tls);
    return tlsrecordshapingOutputQueueBytes(&ls->shaping_output);
}

bool mxbTlsServerProducerPaused(const mxb_fixture_t *fixture)
{
    return tunnelInputHeld(fixture->tls, fixture->child, false) ||
           tunnelConsumerPaused(fixture->tls, fixture->child, false);
}
