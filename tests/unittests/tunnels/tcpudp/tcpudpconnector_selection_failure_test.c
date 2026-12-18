/*
 * Covers: tcpudpconnector selection failure; the explicit inputs, callbacks and expected results below
 * define this suite.
 * CTest: waterwall.tcpudpconnector_selection_failure_unit
 */
/*
 * TcpUdpConnector selection failure injection.
 *
 * Unsupported or ambiguous protocol flags describe one line's metadata, not a broken process. The connector is
 * selected before any line state is committed, so a rejected line must close only its previous side and never
 * reach tunnelUpStreamInit() on a connector branch.
 */
#include "TcpUdpConnector/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"

#include "fixtures/managed_lines.h"
#include "net/tunnel_dispatch.h"

enum
{
    kTestLargeBufferSize = 4096
};

typedef struct tcpudpconnector_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace, tcp, udp;
    tunnel_chain_t  *chain;
    tunnel_t        *tcp_entry, *udp_entry;
    tunnel_t        *prev;
    tunnel_t        *connector;
    tunnel_t        *tcp_connector;
    tunnel_t        *udp_connector;
} tcpudpconnector_fixture_t;

static void fixtureSetup(tcpudpconnector_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev      = twfCreatePrevTunnel(&fixture->trace);
    fixture->connector = tunnelCreate(NULL, sizeof(tcpudpconnector_tstate_t), sizeof(tcpudpconnector_lstate_t));
    fixture->tcp_entry = tunnelCreate(NULL, 0, 0);
    fixture->udp_entry = tunnelCreate(NULL, 0, 0);
    twfRequire(fixture->connector != NULL && fixture->tcp_entry != NULL && fixture->udp_entry != NULL,
               "missing selector or entry");
    fixture->tcp_connector = twfCreateNextTunnel(&fixture->tcp);
    fixture->udp_connector = twfCreateNextTunnel(&fixture->udp);

    fixture->connector->fnInitU    = tcpudpconnectorTunnelUpStreamInit;
    fixture->connector->fnPayloadU = tcpudpconnectorTunnelUpStreamPayload;
    fixture->connector->fnPauseU   = tcpudpconnectorTunnelUpStreamPause;
    fixture->connector->fnResumeU  = tcpudpconnectorTunnelUpStreamResume;
    fixture->connector->fnFinU     = tcpudpconnectorTunnelUpStreamFinish;
    fixture->connector->fnFinD     = tcpudpconnectorTunnelDownStreamFinish;

    tunnelBind(fixture->prev, fixture->connector);
    tunnelBindDown(fixture->connector, fixture->tcp_entry);
    tunnelBindDown(fixture->connector, fixture->udp_entry);
    tunnelBind(fixture->tcp_entry, fixture->tcp_connector);
    tunnelBind(fixture->udp_entry, fixture->udp_connector);
    tcpudpconnector_tstate_t *ts = tunnelGetState(fixture->connector);
    ts->tcp_connector            = fixture->tcp_connector;
    ts->udp_connector            = fixture->udp_connector;
    ts->tcp_entry                = fixture->tcp_entry;
    ts->udp_entry                = fixture->udp_entry;
    tunnel_t *path[]             = {fixture->prev,
                                    fixture->connector,
                                    fixture->tcp_entry,
                                    fixture->tcp_connector,
                                    fixture->udp_entry,
                                    fixture->udp_connector};
    fixture->chain               = twfChainCreate(path, ARRAY_SIZE(path), false);
}

static void fixtureTeardown(tcpudpconnector_fixture_t *fixture)
{
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->tcp_entry);
    tunnelDestroy(fixture->udp_entry);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->connector);
    tunnelDestroy(fixture->tcp_connector);
    tunnelDestroy(fixture->udp_connector);
    twfWorkerEnvTeardown(&fixture->env);
}

typedef struct protocol_flags_s
{
    bool tcp;
    bool udp;
    bool icmp;
    bool packet;
} protocol_flags_t;

static void applyFlags(address_context_t *ctx, protocol_flags_t flags)
{
    ctx->proto_tcp    = flags.tcp;
    ctx->proto_udp    = flags.udp;
    ctx->proto_icmp   = flags.icmp;
    ctx->proto_packet = flags.packet;
}

static void requireRejected(const char *case_name, protocol_flags_t destination, protocol_flags_t source, bool pinned)
{
    twfSetCase(case_name);

    tcpudpconnector_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = twfObservedLine(fixture.prev);

    applyFlags(&l->routing_context.dest_ctx, destination);
    applyFlags(&l->routing_context.src_ctx, source);
    addresscontextSetDestinationPinned(&l->routing_context.dest_ctx, pinned);

    tunnelNextUpStreamInit(fixture.prev, l);

    twfRequireEqualText(fixture.trace.seq, "f", "the rejected line did not close exactly the previous side");
    twfRequireEqualU32(fixture.tcp.next_init, 0, "the TCP connector branch was initialized for a rejected line");
    twfRequireEqualU32(fixture.udp.next_init, 0, "the UDP connector branch was initialized for a rejected line");
    twfRequireLineStateZeroed(l, fixture.connector, "the rejected line state was not zeroed");

    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void requireSelected(const char *case_name, protocol_flags_t destination, protocol_flags_t source,
                            bool expect_tcp)
{
    twfSetCase(case_name);

    tcpudpconnector_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = twfObservedLine(fixture.prev);

    applyFlags(&l->routing_context.dest_ctx, destination);
    applyFlags(&l->routing_context.src_ctx, source);

    tunnelNextUpStreamInit(fixture.prev, l);

    twfRequireEqualU32(fixture.trace.prev_finish, 0, "a valid line was closed instead of connected");
    twfRequireEqualU32(fixture.tcp.next_init, expect_tcp ? 1U : 0U, "the TCP connector branch selection is wrong");
    twfRequireEqualU32(fixture.udp.next_init, expect_tcp ? 0U : 1U, "the UDP connector branch selection is wrong");

    tcpudpconnector_lstate_t *ls = lineGetState(l, fixture.connector);
    twfRequire(ls->selected_connector == (expect_tcp ? fixture.tcp_entry : fixture.udp_entry),
               "the committed line state points at the wrong connector");

    twfRequire(tcpudpconnectorGetSelectedUpStreamTunnel(fixture.connector, l) == ls->selected_connector,
               "the selected connector could not be read back");

    tunnel_t    *child     = expect_tcp ? fixture.tcp_connector : fixture.udp_connector;
    twf_trace_t *receiving = expect_tcp ? &fixture.tcp : &fixture.udp;
    twf_trace_t *other     = expect_tcp ? &fixture.udp : &fixture.tcp;
    twfRequire(lineCanStartWork(l, child) && lineCanStartWork(l, ls->selected_connector),
               "selection skipped the private entry");
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) ==
                   (expect_tcp ? kAddressContextTransportTcp : kAddressContextTransportUdp),
               "selected child did not see an exact destination");
    // Mutating routing metadata after selection cannot switch branches.
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), expect_tcp ? IP_PROTO_UDP : IP_PROTO_TCP);
    tunnelNextUpStreamPause(fixture.prev, l);
    tunnelNextUpStreamResume(fixture.prev, l);
    tunnelNextUpStreamPayload(fixture.prev, l, bufferpoolGetSmallBuffer(lineGetBufferPool(l)));
    tunnelPrevDownStreamEst(child, l);
    tunnelCloseFrom(fixture.prev, l, NULL);
    twfRequireEqualText(receiving->seq, "IURPF", "selected branch lost events during close");
    twfRequireEqualText(other->seq, "", "unused branch received events");
    twfRequireEqualText(fixture.trace.seq, "e", "source received a reflection");
    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void fillReverseQueue(tunnel_t *child, line_t *line)
{
    for (unsigned i = 0; i <= kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPause(child, line);
}

static void testSimultaneousSelection(bool drain)
{
    twfSetCase(drain ? "worker drain follows only the backlogged entry" : "private entry failure preserves sibling");
    tcpudpconnector_fixture_t f;
    fixtureSetup(&f);
    line_t *tcp = twfObservedLine(f.prev);
    line_t *udp = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(tcp), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(udp), IP_PROTO_UDP);
    tunnelNextUpStreamInit(f.prev, tcp);
    tunnelNextUpStreamInit(f.prev, udp);
    if (drain)
    {
        f.udp_connector->fnPauseU = fillReverseQueue;
        tunnelNextUpStreamPause(f.prev, udp);
        twfRequire(linePendingDispatchCount(udp) == 1 && f.trace.len == kTunnelDispatchQuantum &&
                       lineCanStartWork(udp, f.udp_connector),
                   "UDP feedback did not span a worker turn");
        f.trace.len = 0;
    }
    else
        tunnelCloseFrom(f.udp_entry, udp, NULL);
    tunnelNextUpStreamPause(f.prev, tcp);
    tunnelDispatchQuiesce(&f.env.worker);
    tunnelDispatchDrain(&f.env.worker);
    twfRequireEqualText(f.udp.seq, "IF", "UDP participant was stranded or called twice");
    twfRequireEqualText(f.trace.seq, "f", "owner missed UDP failure");
    twfReleaseObservedLine(udp);

    twfRequire(lineCanStartWork(tcp, f.tcp_connector), "UDP loss retired TCP child");
    tunnelCloseFrom(f.prev, tcp, NULL);
    twfRequireEqualText(f.tcp.seq, "IUF", "stop failed to traverse TCP private entry");
    twfRequireEqualText(f.trace.seq, "f", "TCP shutdown reflected Finish");
    twfReleaseObservedLine(tcp);
    fixtureTeardown(&f);
}

int main(void)
{
    const protocol_flags_t none   = {false, false, false, false};
    const protocol_flags_t tcp    = {true, false, false, false};
    const protocol_flags_t udp    = {false, true, false, false};
    const protocol_flags_t both   = {true, true, false, false};
    const protocol_flags_t icmp   = {false, false, true, false};
    const protocol_flags_t packet = {false, false, false, true};

    requireRejected("no destination offer", none, none, false);
    requireRejected("a pinned destination must be exact", both, tcp, true);
    requireRejected("destination is ICMP only", icmp, tcp, false);
    requireRejected("destination is packet only", packet, tcp, false);
    requireRejected("source TCP cannot substitute for the destination", none, tcp, false);
    requireRejected("source UDP cannot substitute for the destination", none, udp, false);
    requireRejected("destination mixes TCP and ICMP", (protocol_flags_t) {true, false, true, false}, tcp, false);

    requireSelected("destination TCP selects the TCP connector", tcp, none, true);
    requireSelected("destination UDP selects the UDP connector", udp, none, false);
    requireSelected("flexible destination prefers TCP", both, udp, true);

    testSimultaneousSelection(false);
    testSimultaneousSelection(true);

    printf("tcpudpconnector_selection_failure_test: all cases passed\n");
    return 0;
}
