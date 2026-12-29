/*
 * Real client and server memory peers around TlsServer -> TlsClient.
 * CTest: waterwall.tls_stacked_acceptance_unit
 */
#include "TlsClient/interface.h"
#include "TlsServer/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "net/tunnel_progress.h"
#include "tls_peer_fixture.h"
#include "tunnel_flow_advanced.h"
#include "wfrand.h"

static tls_peer_t front, back;
static unsigned   outbound_inits, frontend_flights, outbound_writes;
static bool       queue_final_flight, final_queued;

static void backendInit(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(++outbound_inits == 1 && SSL_is_init_finished(front.ssl) && lineTunnelIsAttached(line, front.tls) &&
                   lineTunnelIsAttached(line, back.tls),
               "outbound transport initialized before inbound TLS success or more than once");
}

static input_result_t frontendCiphertext(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ++frontend_flights;
    tlsPeerAccept(&front, sbufGetRawPtr(buf), sbufGetLength(buf));
    lineReuseBuffer(line, buf);
    if (queue_final_flight && ! final_queued && tlsPeerHandshake(&front))
    {
        /* Queue independent downstream work before the client Finished. */
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelDownstreamEst(wire, line);
        twfRequire(SSL_write(front.ssl, "first", 5) == 5, "queued client application write");
        tlsPeerSubmit(&front, wire, line);
        final_queued = true;
    }
    return kInputReady;
}

static input_result_t backendCiphertext(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard wire;
    twfRequire(outbound_inits == 1, "outbound bytes preceded backend Init");
    ++outbound_writes;
    tlsPeerAccept(&back, sbufGetRawPtr(buf), sbufGetLength(buf));
    lineReuseBuffer(line, buf);
    return kInputReady;
}

/* One socket read can hold hundreds of short records. Queues charge the
 * allocation, so a buffer for each record would exceed a blocked line's limit. */
static void shortRecords(wloop_t *loop, tunnel_t *wire, line_t *line, bool upstream)
{
    twfSetCase(upstream ? "TlsServer gathers short records behind a blocked receiver"
                        : "TlsClient gathers short records behind a blocked receiver");
    enum
    {
        kRecords = 500,
        kRecord  = 100,
        kBytes   = kRecords * kRecord
    };
    tls_peer_t *sender   = upstream ? &front : &back;
    tls_peer_t *reader   = upstream ? &back : &front;
    tunnel_t   *receiver = reader->tls;
    (upstream ? tunnelHoldUpstreamInput : tunnelHoldDownstreamInput)(receiver, line);
    for (unsigned i = 0; i < kRecords; ++i)
    {
        uint8_t record[kRecord];
        for (unsigned j = 0; j < kRecord; ++j)
            record[j] = (uint8_t) ((i * kRecord + j) % 251);
        twfRequire(SSL_write(sender->ssl, record, kRecord) == kRecord, "short TLS record");
    }
    tlsPeerSubmit(sender, wire, line);
    twfRequire(lineIsAlive(line) && ! line->aborting, "short records used up the blocked line's budget");
    const buffer_budget_cost_t cost = lineQueuedCost(line, upstream);
    twfRequire(cost.bytes == kBytes && cost.charge < 8 * kBytes, "queued records keep mostly empty buffers");
    (upstream ? tunnelReleaseUpstreamInput : tunnelReleaseDownstreamInput)(receiver, line);
    for (unsigned i = 0; tunnelDispatchHasRunnableEntries(line); ++i)
        twfRequire(i < 64 && wloopProcessEvents(loop, 0) >= 0, "gathered records stalled");
    static uint8_t received[kBytes + 1];
    size_t         total = 0;
    for (int n; (n = SSL_read(reader->ssl, received + total, (int) (sizeof(received) - total))) > 0;)
        total += (size_t) n;
    twfRequire(total == kBytes, "gathered records lost or repeated bytes");
    for (size_t i = 0; i < kBytes; ++i)
        twfRequire(received[i] == (uint8_t) (i % 251), "gathered records changed their order");
}

static void stackedHandshake(bool coalesced, bool queued)
{
    twfSetCase(coalesced ? "stacked TLS carries plaintext alongside client Finished"
                         : "stacked TLS accepts a greeting without a first application write");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 65536, 96);
    tlsPeerCreate(&front, false, tlsserverTunnelCreate, kTlsPeerUnshaped);
    tlsPeerCreate(&back, true, tlsclientTunnelCreate, kTlsPeerUnshaped);
    twf_trace_t ingress = {0}, egress = {0};
    tunnel_t   *source = twfCreatePrevTunnel(&ingress);
    tunnel_t   *wire   = twfCreateNextTunnel(&egress);
    source->fnPayloadD = frontendCiphertext;
    wire->fnInitU      = backendInit;
    wire->fnPayloadU   = backendCiphertext;
    tunnelBind(source, front.tls);
    tunnelBind(front.tls, back.tls);
    tunnelBind(back.tls, wire);
    tunnel_t       *path[] = {source, front.tls, back.tls, wire};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *line   = twfObservedLine(source);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    outbound_inits = frontend_flights = outbound_writes = 0;
    queue_final_flight                                  = queued;
    final_queued                                        = false;
    tunnelNextUpstreamInit(source, line);
    twfRequire(! lineTunnelIsAttached(line, back.tls) && ! outbound_inits && ! outbound_writes,
               "incoming Init exposed the outbound TLS branch");

    bool ready = false;
    for (unsigned round = 0; ! ready; ++round)
    {
        twfRequire(round < 8 && ! outbound_inits && ! lineTunnelIsAttached(line, back.tls),
                   "inbound handshake stalled or selected an early outbound branch");
        ready = tlsPeerHandshake(&front);
        if (ready && coalesced)
            twfRequire(SSL_write(front.ssl, "first", 5) == 5, "coalesced input");
        tlsPeerSubmit(&front, source, line);
        if (final_queued)
        {
            twfRequire(! outbound_inits && ! lineTunnelIsAttached(line, back.tls) &&
                           tunnelReceiverPayloadPending(front.tls, line, true),
                       "TLS admitted its service ahead of the queued Finished");
            for (unsigned i = 0; tunnelDispatchHasRunnableEntries(line); ++i)
                twfRequire(i < 8 && wloopProcessEvents(env.loop, 0) >= 0, "queued TLS opening stalled");
            ready = true;
        }
    }
    twfRequire(final_queued == queued && outbound_inits == 1 && outbound_writes && frontend_flights >= 2 &&
                   ! tlsclientTunnelIsHandshakeCompleted(back.tls, line) &&
                   tunnelReceiverPayloadPending(back.tls, line, true) == coalesced,
               "final inbound output, delayed outbound Init or held application input missing");
    const unsigned before_greeting = frontend_flights;
    ready                          = false;
    for (unsigned round = 0; ! ready; ++round)
    {
        twfRequire(round < 8 && frontend_flights == before_greeting,
                   "outbound TLS stalled or caused early application output");
        ready = tlsPeerHandshake(&back);
        if (ready)
            twfRequire(SSL_write(back.ssl, "greeting", 8) == 8, "outbound peer greeting");
        tlsPeerSubmit(&back, wire, line);
    }
    uint8_t plaintext[16];
    twfRequire(tlsclientTunnelIsHandshakeCompleted(back.tls, line) && frontend_flights > before_greeting &&
                   SSL_read(front.ssl, plaintext, sizeof(plaintext)) == 8 && memoryEqual(plaintext, "greeting", 8),
               "immediate backend greeting overtook final handshake output or stalled");
    if (! coalesced)
    {
        twfRequire(SSL_write(front.ssl, "first", 5) == 5, "application reply after greeting");
        tlsPeerSubmit(&front, source, line);
    }
    twfRequire(! tunnelReceiverPayloadPending(back.tls, line, true) &&
                   SSL_read(back.ssl, plaintext, sizeof(plaintext)) == 5 && memoryEqual(plaintext, "first", 5),
               "outbound TLS lost or reordered the original application input");
    if (! coalesced)
    {
        shortRecords(env.loop, source, line, true);
        shortRecords(env.loop, wire, line, false);
    }
    tunnelCloseFrom(source, line);
    twfRequire(! lineIsAlive(line) && egress.next_finish == 1 && ! ingress.prev_finish,
               "stacked TLS did not settle once");
    twfRequireLineStateZeroed(line, front.tls, "TLS server cleanup");
    twfRequireLineStateZeroed(line, back.tls, "TLS client cleanup");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tlsPeerDestroy(&front);
    tlsPeerDestroy(&back);
    tunnelDestroy(source);
    tunnelDestroy(wire);
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "secure random startup");
    frandInit();
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "OpenSSL startup");
    stackedHandshake(false, false);
    stackedHandshake(true, false);
    stackedHandshake(true, true);
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
