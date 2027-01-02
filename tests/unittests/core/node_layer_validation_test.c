/*
 * Covers: node layer validation.
 * Cases: testValidL4Chain, testValidTransparentMiddleChainL4, testValidTransparentMiddleChainL3,
 * testValidMultiHopTransparent, testValidOppositeLayerChainL3toL4, testValidOppositeLayerChainL4toL3,
 * testValidBridgeSameLayerL3, testValidBridgeSameLayerL4; the driver lists the remaining cases
 * CTest: waterwall.node_layer_validation_no_splice_unit; waterwall.node_layer_validation_unit
 * Organization: Metadata, topology solving and splice eligibility are one validation matrix built
 * through the same node/chain constructors. The packet execution cases check the resulting topology
 * rather than an independent fixture.
 */
/*
 * Tests strict node capability and layer group validation rules in NodeManager,
 * along with the bounded monotonic edge-domain constraint solver.
 */

#include "wwapi.h"

#include "fixtures/managed_lines.h"
#include "fixtures/worker_registry_fixture.h"
#include "fixtures/worker_shutdown.h"
#include "node_builder/input_hints.h"
#include "test_assert.h"
#include "tunnel_startup.h"
#include "wevent.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#ifdef WW_TEST_SOCKS_SPLICE_NODES
#include "DomainResolver/interface.h"
#include "Socks5Client/interface.h"
#include "Socks5Server/interface.h"
#endif

#ifdef WW_TEST_FRAMED_SPLICE_NODES
#include "HeaderServer/interface.h"
#include "KeepAliveClient/interface.h"
#include "KeepAliveServer/interface.h"
#endif
#ifdef WW_TEST_REVERSE_SERVER_SPLICE
#include "Bridge/interface.h"
#include "ReverseServer/interface.h"
#endif
#ifdef WW_TEST_ROUTER_SPLICE_NODES
#include "Router/interface.h"
#include "SniffRouter/interface.h"
#endif
#ifdef WW_TEST_HALFDUPLEX_SPLICE_NODES
#include "HalfDuplexClient/interface.h"
#include "HalfDuplexServer/interface.h"
#endif

#ifdef WW_TEST_REAL_TCP_MUX_NODES
#include "MuxClient/interface.h"
#include "MuxServer/interface.h"
#include "TcpConnector/interface.h"
#include "TcpListener/interface.h"
#endif

#ifdef WW_TEST_EASY_SPLICE_NODES
#include "BlackHole/interface.h"
#include "Bridge/interface.h"
#include "HeaderClient/interface.h"
#include "JunkDatagramSender/interface.h"
#include "ReverseClient/interface.h"
#include "UserController/interface.h"
#endif

#ifdef WW_TEST_UDP_SPLICE_NODES
#include "TcpConnector/interface.h"
#include "TcpListener/interface.h"
#include "TcpUdpConnector/interface.h"
#include "TcpUdpListener/interface.h"
#include "UdpConnector/interface.h"
#include "UdpListener/interface.h"
#endif

#include "managers/node_manager.c" // NOLINT: exercises private chain assembly and packet bootstrap

static void bindTunnels(tunnel_t *from, tunnel_t *to)
{
    from->next = to;
    to->prev   = from;
}

static void requireDetached(const tunnel_t *t)
{
    require(! t->chain && ! t->prev && ! t->next && t->chain_index == 0 && t->lstate_offset == 0,
            "rejected topology left a link or slot on a tunnel");
}

static tunnel_chain_t *assembleOneChain(tunnel_t *const *roots, size_t count, wid_t workers)
{
    tunnel_chain_t *chains[kMaxChainLen];
    size_t          chain_count = 0;
    require(count <= ARRAY_SIZE(chains), "fixture needs more space for chain results");
    for (size_t i = 0; i < count; ++i)
        roots[i]->node->instance = roots[i];
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(topologyBuild(roots, count, workers, chains, &chain_count), "topology assembly failed");
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "topology assembly reported a startup failure");
    require(chain_count == 1, "related paths were assigned separate chains");
    require(chains[0]->layer_solution_ready && ! chains[0]->finalized && ! chains[0]->masterpool_line_pool,
            "builder must solve the topology before returning it for finalization");
    return chains[0];
}

static void requireTopologyRefused(tunnel_t *const *roots, size_t count)
{
    tunnel_chain_t *chains[kMaxChainLen];
    size_t          chain_count = count;
    require(count <= ARRAY_SIZE(chains), "fixture needs more space for chain results");
    for (size_t i = 0; i < count; ++i)
        roots[i]->node->instance = roots[i];
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(! topologyBuild(roots, count, 1, chains, &chain_count), "accepted incompatible topology");
    require(wwStartupContextEnd(&startup).exit_code == 1 && chain_count == 0,
            "builder did not record and roll back the topology failure");
    for (size_t i = 0; i < count; ++i)
        requireDetached(roots[i]);
}

/* ========================================================================= */
/* 1. Valid Chain Solving Tests (Direct Solver)                             */
/* ========================================================================= */

static void testValidL4Chain(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid = {
        .name                  = (char *) "mid",
        .type                  = (char *) "TlsClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayer4,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_mid  = {.node = &n_mid};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_mid);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_mid.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Valid L4 chain was rejected");
    require(chain.layer_solution_ready, "layer_solution_ready not set");
    require(! chain.contains_packet_node, "L4 chain marked as packet chain");
    require(chain.resolved_next_layer[0] == kLayerDomainL4, "head next layer not L4");
    require(chain.resolved_prev_layer[1] == kLayerDomainL4, "mid prev layer not L4");
    require(chain.resolved_next_layer[1] == kLayerDomainL4, "mid next layer not L4");
    require(chain.resolved_prev_layer[2] == kLayerDomainL4, "tail prev layer not L4");
}

static bool describeInputHelper(tunnel_t *owner, topology_t *graph)
{
    return topologyBefore(graph, owner, *(tunnel_t **) tunnelGetState(owner));
}

static void testConfiguredL4Links(void)
{
    node_t source = {
        .type                  = (char *) "TestNode",
        .name                  = (char *) "source",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4Stream,
        .layer_group_prev_node = kNodeLayerNone,
        .hash_next             = 1,
    };
    node_t helper = {
        .type                  = (char *) "TestNode",
        .name                  = (char *) "helper",
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t sink = {
        .type                  = (char *) "TestNode",
        .name                  = (char *) "sink",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4Datagram,
    };
    tunnel_chain_t chain   = {0};
    tunnel_t       from    = {.node = &source};
    tunnel_t       between = {.node = &helper};
    tunnel_t       to      = {.node = &sink};
    sink.instance          = &to;

    bindTunnels(&from, &between);
    bindTunnels(&between, &to);
    require(tunnelchainInsert(&chain, &from) && tunnelchainInsert(&chain, &between) && tunnelchainInsert(&chain, &to),
            "configured endpoints require indexed slots");

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "coarse solve refused compatible L4 layers");
    require(nodeLayerValidateL4Link(&from, kTunnelLayerSideNext, &between, &status),
            "bare L4 helper did not admit stream");
    require(nodeLayerValidateL4Link(&between, kTunnelLayerSideNext, &to, &status),
            "bare L4 helper did not admit datagram");
    require(! nodeLayerValidateL4Link(&from, kTunnelLayerSideNext, &to, &status),
            "accepted mismatched configured L4 sides");
    require(status.code == kNodeLayerSolverErrConflict && status.primary_tunnel == &from &&
                status.secondary_tunnel == &to && strstr(status.message, "source.next supports stream") != NULL &&
                strstr(status.message, "sink.prev supports datagram") != NULL,
            "configured mismatch diagnostic did not identify both sides and kinds");

    // The target inserts a broad helper. The declared endpoints still have to agree.
    sink.hash_name   = source.hash_next;
    source.hash_name = 2;
    source.next      = sink.name;
    tunnel_t  head   = {.node = &source};
    tunnel_t  input  = {.node = &helper};
    tunnel_t *owner  = tunnelCreate(&sink, sizeof(tunnel_t *), 0);
    require(owner != NULL, "could not create helper owner");
    *(tunnel_t **) tunnelGetState(owner) = &input;
    owner->onDescribe                    = describeInputHelper;
    tunnel_t *configured[]               = {&head, owner};
    requireTopologyRefused(configured, ARRAY_SIZE(configured));
    requireDetached(&input);
    source.layer_group_next_node = kNodeLayer4;
    tunnel_chain_t *solved       = assembleOneChain(configured, ARRAY_SIZE(configured), 1);
    require(head.next == &input && input.next == owner, "broad L4 source lost its private target entry");
    tunnelchainDestroy(solved);
    tunnelDestroy(owner);
}

static void testInputHintMetadata(void)
{
    node_t                             hints[]   = {nodeHintConnectionINGet(), nodeHintPacketINGet()};
    static const enum node_layer_group layers[]  = {kNodeLayer4, kNodeLayer3};
    static const node_layer_domain_t   domains[] = {kLayerDomainL4, kLayerDomainL3};

    node_t sink_node = {
        .name                  = (char *) "sink",
        .type                  = (char *) "TestDualLayerSink",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerNone,
    };

    for (unsigned i = 0; i < ARRAY_SIZE(hints); ++i)
    {
        node_t *hint = &hints[i];
        require(hint->flags == kNodeFlagChainHead, "input hint does not describe a chain head");
        require(hint->layer_group_prev_node == kNodeLayerNone && hint->layer_group == layers[i] &&
                    hint->layer_group_next_node == layers[i],
                "input hint does not declare its input layer");
        require(hint->required_padding_left == 0, "input hint requires buffer padding");

        hint->name = (char *) "entry";

        tunnel_t       head  = {.node = hint};
        tunnel_t       sink  = {.node = &sink_node};
        tunnel_chain_t chain = {0};
        bindTunnels(&head, &sink);
        tunnelarrayInsert(&chain.tunnels, &head);
        tunnelarrayInsert(&chain.tunnels, &sink);
        head.chain = &chain;
        sink.chain = &chain;

        node_layer_solver_status_t status = {0};
        require(nodeLayerSolveChain(&chain, &status), "input hint metadata cannot connect to a dual-layer sink");
        require(chain.resolved_next_layer[0] == domains[i] && chain.resolved_prev_layer[1] == domains[i],
                "input hint solved to the wrong layer");
        memoryFree(hint->type);
    }
}

static void testValidTransparentMiddleChainL4(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid = {
        .name                  = (char *) "mid",
        .type                  = (char *) "ObfuscatorClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_mid  = {.node = &n_mid};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_mid);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_mid.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Valid L4 transparent middle chain was rejected");
    require(chain.resolved_next_layer[0] == kLayerDomainL4, "head next layer not L4");
    require(chain.resolved_prev_layer[1] == kLayerDomainL4, "mid prev layer not L4");
    require(chain.resolved_next_layer[1] == kLayerDomainL4, "mid next layer not L4");
    require(chain.resolved_prev_layer[2] == kLayerDomainL4, "tail prev layer not L4");
}

static void testValidTransparentMiddleChainL3(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid = {
        .name                  = (char *) "mid",
        .type                  = (char *) "ObfuscatorClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_mid  = {.node = &n_mid};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_mid);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_mid.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Valid L3 transparent middle chain was rejected");
    require(chain.contains_packet_node, "L3 chain not marked as packet chain");
    require(chain.resolved_next_layer[0] == kLayerDomainL3, "head next layer not L3");
    require(chain.resolved_prev_layer[1] == kLayerDomainL3, "mid prev layer not L3");
    require(chain.resolved_next_layer[1] == kLayerDomainL3, "mid next layer not L3");
    require(chain.resolved_prev_layer[2] == kLayerDomainL3, "tail prev layer not L3");
}

static void testValidMultiHopTransparent(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid1 = {
        .name                  = (char *) "mid1",
        .type                  = (char *) "Disturber",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_mid2 = {
        .name                  = (char *) "mid2",
        .type                  = (char *) "SpeedLimit",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_mid1 = {.node = &n_mid1};
    tunnel_t t_mid2 = {.node = &n_mid2};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_mid1);
    bindTunnels(&t_mid1, &t_mid2);
    bindTunnels(&t_mid2, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_mid1);
    tunnelarrayInsert(&chain.tunnels, &t_mid2);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_mid1.chain = &chain;
    t_mid2.chain = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Multi-hop transparent chain was rejected");
    require(chain.resolved_next_layer[0] == kLayerDomainL3, "head next not L3");
    require(chain.resolved_prev_layer[1] == kLayerDomainL3, "mid1 prev not L3");
    require(chain.resolved_next_layer[1] == kLayerDomainL3, "mid1 next not L3");
    require(chain.resolved_prev_layer[2] == kLayerDomainL3, "mid2 prev not L3");
    require(chain.resolved_next_layer[2] == kLayerDomainL3, "mid2 next not L3");
    require(chain.resolved_prev_layer[3] == kLayerDomainL3, "tail prev not L3");
}

static void testValidOppositeLayerChainL3toL4(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid = {
        .name                  = (char *) "bridge",
        .type                  = (char *) "ConnectionToPackets",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything | kNodeLayerOppositePrev,
        .layer_group_prev_node = kNodeLayerAnything | kNodeLayerOppositeNext,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_mid  = {.node = &n_mid};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_mid);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_mid.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Valid L3->L4 opposite layer chain was rejected");
    require(chain.contains_packet_node, "L3->L4 bridge not marked as packet chain");
    require(chain.resolved_next_layer[0] == kLayerDomainL3, "head next not L3");
    require(chain.resolved_prev_layer[1] == kLayerDomainL3, "bridge prev not L3");
    require(chain.resolved_next_layer[1] == kLayerDomainL4, "bridge next not L4");
    require(chain.resolved_prev_layer[2] == kLayerDomainL4, "tail prev not L4");
}

static void testValidOppositeLayerChainL4toL3(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid = {
        .name                  = (char *) "bridge",
        .type                  = (char *) "PacketsToStream",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything | kNodeLayerOppositePrev,
        .layer_group_prev_node = kNodeLayerAnything | kNodeLayerOppositeNext,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_mid  = {.node = &n_mid};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_mid);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_mid.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Valid L4->L3 opposite layer chain was rejected");
    require(chain.contains_packet_node, "L4->L3 bridge not marked as packet chain");
    require(chain.resolved_next_layer[0] == kLayerDomainL4, "head next not L4");
    require(chain.resolved_prev_layer[1] == kLayerDomainL4, "bridge prev not L4");
    require(chain.resolved_next_layer[1] == kLayerDomainL3, "bridge next not L3");
    require(chain.resolved_prev_layer[2] == kLayerDomainL3, "tail prev not L3");
}

/* ========================================================================= */
/* 2. Finding 1: Bridge Pair Logical Relation Tests                          */
/* ========================================================================= */

static void testValidBridgeSameLayerL3(void)
{
    node_t n_tun = {
        .name                  = (char *) "tun",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };
    node_t n_ping = {
        .name                  = (char *) "ping",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };

    tunnel_t t_tun  = {.node = &n_tun};
    tunnel_t t_br_a = {.node = &n_br_a};
    tunnel_t t_ping = {.node = &n_ping};
    tunnel_t t_br_b = {.node = &n_br_b};

    bindTunnels(&t_tun, &t_br_a);
    bindTunnels(&t_ping, &t_br_b);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_tun);
    tunnelarrayInsert(&chain.tunnels, &t_br_a);
    tunnelarrayInsert(&chain.tunnels, &t_ping);
    tunnelarrayInsert(&chain.tunnels, &t_br_b);
    t_tun.chain  = &chain;
    t_br_a.chain = &chain;
    t_ping.chain = &chain;
    t_br_b.chain = &chain;

    require(tunnelchainRegisterLayerRelation(
                &chain, &t_br_a, kTunnelLayerSidePrev, &t_br_b, kTunnelLayerSidePrev, kTunnelLayerRelationSame),
            "failed to register Bridge prev relation");

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "L3-L3 Bridge pair was rejected");
    require(chain.resolved_next_layer[0] == kLayerDomainL3, "tun next not L3");
    require(chain.resolved_prev_layer[1] == kLayerDomainL3, "bridge-a prev not L3");
    require(chain.resolved_next_layer[2] == kLayerDomainL3, "ping next not L3");
    require(chain.resolved_prev_layer[3] == kLayerDomainL3, "bridge-b prev not L3");
}

static void testValidBridgeSameLayerL4(void)
{
    node_t n_tcp_in = {
        .name                  = (char *) "tcp-in",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };
    node_t n_tcp_out = {
        .name                  = (char *) "tcp-out",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };

    tunnel_t t_tcp_in  = {.node = &n_tcp_in};
    tunnel_t t_br_a    = {.node = &n_br_a};
    tunnel_t t_br_b    = {.node = &n_br_b};
    tunnel_t t_tcp_out = {.node = &n_tcp_out};

    bindTunnels(&t_tcp_in, &t_br_a);
    bindTunnels(&t_br_b, &t_tcp_out);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_tcp_in);
    tunnelarrayInsert(&chain.tunnels, &t_br_a);
    tunnelarrayInsert(&chain.tunnels, &t_br_b);
    tunnelarrayInsert(&chain.tunnels, &t_tcp_out);
    t_tcp_in.chain  = &chain;
    t_br_a.chain    = &chain;
    t_br_b.chain    = &chain;
    t_tcp_out.chain = &chain;

    require(tunnelchainRegisterLayerRelation(
                &chain, &t_br_a, kTunnelLayerSidePrev, &t_br_b, kTunnelLayerSideNext, kTunnelLayerRelationSame),
            "failed to register Bridge relation");

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "L4-L4 Bridge pair was rejected");
    require(! chain.contains_packet_node, "L4 Bridge pair marked as packet chain");
    require(chain.resolved_next_layer[0] == kLayerDomainL4, "tcp-in next not L4");
    require(chain.resolved_prev_layer[1] == kLayerDomainL4, "bridge-a prev not L4");
    require(chain.resolved_next_layer[2] == kLayerDomainL4, "bridge-b next not L4");
    require(chain.resolved_prev_layer[3] == kLayerDomainL4, "tcp-out prev not L4");
}

static void testRejectBridgeMixedLayerL3L4(void)
{
    node_t n_tun = {
        .name                  = (char *) "tun-in",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };
    node_t n_tcp = {
        .name                  = (char *) "tcp-in",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };

    tunnel_t t_tun  = {.node = &n_tun};
    tunnel_t t_br_a = {.node = &n_br_a};
    tunnel_t t_tcp  = {.node = &n_tcp};
    tunnel_t t_br_b = {.node = &n_br_b};

    bindTunnels(&t_tun, &t_br_a);
    bindTunnels(&t_tcp, &t_br_b);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_tun);
    tunnelarrayInsert(&chain.tunnels, &t_br_a);
    tunnelarrayInsert(&chain.tunnels, &t_tcp);
    tunnelarrayInsert(&chain.tunnels, &t_br_b);
    t_tun.chain  = &chain;
    t_br_a.chain = &chain;
    t_tcp.chain  = &chain;
    t_br_b.chain = &chain;

    require(tunnelchainRegisterLayerRelation(
                &chain, &t_br_a, kTunnelLayerSidePrev, &t_br_b, kTunnelLayerSidePrev, kTunnelLayerRelationSame),
            "failed to register Bridge relation");

    node_layer_solver_status_t status = {0};
    require(! nodeLayerSolveChain(&chain, &status), "Mixed L3/L4 Bridge pair was accepted");
    require(status.code == kNodeLayerSolverErrConflict, "Wrong solver error code for Bridge conflict");
    require(strstr(status.message, "bridge-a") != NULL, "Diagnostic does not mention bridge-a");
    require(strstr(status.message, "bridge-b") != NULL, "Diagnostic does not mention bridge-b");
}

static void testRejectBridgeMixedLayerAcrossTransparent(void)
{
    node_t n_tun = {
        .name                  = (char *) "tun-in",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_obf1 = {
        .name                  = (char *) "obf1",
        .type                  = (char *) "ObfuscatorClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };
    node_t n_tcp = {
        .name                  = (char *) "tcp-in",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_obf2 = {
        .name                  = (char *) "obf2",
        .type                  = (char *) "ObfuscatorServer",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };

    tunnel_t t_tun  = {.node = &n_tun};
    tunnel_t t_obf1 = {.node = &n_obf1};
    tunnel_t t_br_a = {.node = &n_br_a};
    tunnel_t t_tcp  = {.node = &n_tcp};
    tunnel_t t_obf2 = {.node = &n_obf2};
    tunnel_t t_br_b = {.node = &n_br_b};

    bindTunnels(&t_tun, &t_obf1);
    bindTunnels(&t_obf1, &t_br_a);

    bindTunnels(&t_tcp, &t_obf2);
    bindTunnels(&t_obf2, &t_br_b);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_tun);
    tunnelarrayInsert(&chain.tunnels, &t_obf1);
    tunnelarrayInsert(&chain.tunnels, &t_br_a);
    tunnelarrayInsert(&chain.tunnels, &t_tcp);
    tunnelarrayInsert(&chain.tunnels, &t_obf2);
    tunnelarrayInsert(&chain.tunnels, &t_br_b);
    t_tun.chain  = &chain;
    t_obf1.chain = &chain;
    t_br_a.chain = &chain;
    t_tcp.chain  = &chain;
    t_obf2.chain = &chain;
    t_br_b.chain = &chain;

    require(tunnelchainRegisterLayerRelation(
                &chain, &t_br_a, kTunnelLayerSidePrev, &t_br_b, kTunnelLayerSidePrev, kTunnelLayerRelationSame),
            "failed to register Bridge relation");

    node_layer_solver_status_t status = {0};
    require(! nodeLayerSolveChain(&chain, &status), "Transparent run before mixed Bridge pair did not fail");
    require(status.code == kNodeLayerSolverErrConflict, "Wrong error code for transparent Bridge conflict");
}

static bool describeBridgePair(tunnel_t *t, topology_t *graph)
{
    tunnel_t *peer = *(tunnel_t **) tunnelGetState(t);
    return topologyRelate(graph, t, kTunnelLayerSidePrev, peer, kTunnelLayerSidePrev, kTunnelLayerRelationSame);
}

static void testBridgeRelationsAcrossPaths(void)
{
    node_t n_tun = {
        .name                  = (char *) "tun-in",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };
    node_t n_ping = {
        .name                  = (char *) "ping-in",
        .type                  = (char *) "PingClient",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
    };

    tunnel_t t_tun  = {.node = &n_tun};
    tunnel_t t_ping = {.node = &n_ping};
    n_tun.next      = n_br_a.name;
    n_ping.next     = n_br_b.name;
    n_tun.hash_next = n_br_a.hash_name = 1;
    n_ping.hash_next = n_br_b.hash_name = 2;
    n_tun.hash_name                     = 3;
    n_ping.hash_name                    = 4;
    tunnel_t *t_br_a                    = tunnelCreate(&n_br_a, sizeof(tunnel_t *), 0);
    tunnel_t *t_br_b                    = tunnelCreate(&n_br_b, sizeof(tunnel_t *), 0);
    require(t_br_a != NULL && t_br_b != NULL, "failed to create paired relays");
    *(tunnel_t **) tunnelGetState(t_br_a) = t_br_b;
    *(tunnel_t **) tunnelGetState(t_br_b) = t_br_a;
    t_br_a->onDescribe = t_br_b->onDescribe = describeBridgePair;
    tunnel_t       *roots[]                 = {t_br_b, &t_tun, t_br_a, &t_ping};
    tunnel_chain_t *chain                   = assembleOneChain(roots, ARRAY_SIZE(roots), 0);
    require(chain->tunnels.len == 4 && chain->layer_relations_count == 1,
            "paired paths lost or duplicated their shared relation");
    require(t_tun.next == t_br_a && t_ping.next == t_br_b && ! t_br_a->next && ! t_br_b->next,
            "paired relays were wired as ordinary successors");
    require(chain->resolved_next_layer[t_tun.chain_index] == kLayerDomainL3, "tun next layer not L3");
    tunnelchainDestroy(chain);
    tunnelDestroy(t_br_a);
    tunnelDestroy(t_br_b);
}

/* ========================================================================= */
/* 3. Finding 2: Conditional SameAs and LoggerTunnel Tests                  */
/* ========================================================================= */

static node_t makeLoggerTunnelNode(const char *name)
{
    node_t node = {
        .name                  = (char *) name,
        .type                  = (char *) "LoggerTunnel",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    return node;
}

static node_t makeOptionalTransparentNode(const char *name)
{
    node_t node = makeLoggerTunnelNode(name);
    node.type   = (char *) "OptionalTransparent";
    node.flags  = kNodeFlagChainHead | kNodeFlagChainEnd | kNodeFlagNoChain;
    return node;
}

static bool describeOppositeEnds(tunnel_t *head, topology_t *graph)
{
    tunnel_t *tail = *(tunnel_t **) tunnelGetState(head);
    return topologyRelate(graph, head, kTunnelLayerSideNext, tail, kTunnelLayerSidePrev, kTunnelLayerRelationOpposite);
}

static void testUnfixedLayerRelations(void)
{
    testCaseSet("same and opposite relations on dual-layer edges");
    // All three edges admit either layer. The two middle nodes require
    // equality, yet the end-to-end relation demands opposite layers.
    node_t    nodes[] = {makeOptionalTransparentNode("head"),
                         makeLoggerTunnelNode("middle"),
                         makeLoggerTunnelNode("relay"),
                         makeOptionalTransparentNode("tail")};
    tunnel_t *roots[ARRAY_SIZE(nodes)];
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        nodes[i].hash_name = i + 1U;
        if (i != 0)
        {
            nodes[i - 1].next      = nodes[i].name;
            nodes[i - 1].hash_next = nodes[i].hash_name;
        }
        roots[i] = tunnelCreate(&nodes[i], i == 0 ? sizeof(tunnel_t *) : 0, 0);
        require(roots[i] != NULL, "could not create dual-layer path");
    }
    roots[0]->onDescribe                    = describeOppositeEnds;
    *(tunnel_t **) tunnelGetState(roots[0]) = roots[3];
    requireTopologyRefused(roots, ARRAY_SIZE(roots));

    // A converter makes both orientations valid. Neither should be chosen
    // until a node on this path requires a particular layer.
    nodes[1].layer_group_prev_node = kNodeLayerAnything | kNodeLayerOppositeNext;
    nodes[1].layer_group_next_node = kNodeLayerAnything | kNodeLayerOppositePrev;
    tunnel_chain_t *chain          = assembleOneChain(roots, ARRAY_SIZE(roots), 1);
    require(chain->contains_packet_node &&
                tunnelchainGetResolvedNextLayer(chain, roots[0]->chain_index) == kLayerDomainAny &&
                tunnelchainGetResolvedPrevLayer(chain, roots[3]->chain_index) == kLayerDomainAny,
            "a consistent unresolved group was fixed to an arbitrary layer");
    require(! tunnelIsManagerPacketInitHead(chain, roots[0]->chain_index), "an unresolved layer started a packet path");
    tunnelchainDestroy(chain);
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        tunnelDestroy(roots[i]);
}

// Use real config ownership so rollback also exercises nodemanagerDestroyConfig().
static tunnel_t *configuredTunnel(node_manager_config_t *cfg, node_t metadata, size_t state_size, size_t line_size)
{
    require(cfg != NULL, "could not allocate fixture configuration");
    node_t *node              = nodemanagerNewNode();
    *node                     = metadata;
    node->name                = stringDuplicate(metadata.name);
    node->type                = stringDuplicate(metadata.type);
    node->hash_name           = calcHashBytes(node->name, stringLength(node->name));
    node->node_manager_config = cfg;
    require(registerNodeInMap(node, cfg), "fixture node registration failed");
    node->instance = tunnelCreate(node, state_size, line_size);
    require(node->instance != NULL, "fixture tunnel construction failed");
    return node->instance;
}

static void configuredNext(tunnel_t *from, tunnel_t *to)
{
    from->node->next      = stringDuplicate(to->node->name);
    from->node->hash_next = to->node->hash_name;
}

static unsigned validations;

typedef struct
{
    tunnel_t *other;
    tunnel_t *entry;
} refusal_state_t;

static bool describeRefusedOutput(tunnel_t *t, topology_t *graph)
{
    refusal_state_t *state = tunnelGetState(t);
    return topologyConnect(graph, t, topologyNext(graph, t), &state->entry);
}

static bool refuseSolvedTopology(const tunnel_t *t)
{
    const tunnel_chain_t  *chain = t->chain;
    const refusal_state_t *state = tunnelGetConstState(t);
    const tunnel_t        *other = state->other;
    require(t->next && state->entry == t->next, "validator did not see its resolved entry");
    require(chain->layer_solution_ready && t->chain_index < chain->tunnels.len &&
                chain->tunnels.tuns[t->chain_index] == t,
            "validator ran without the solved, indexed topology");
    require(other->chain && other->chain != chain && other->chain->layer_solution_ready,
            "validator ran before the independent topology was solved");
    require(! other->chain->finalized && ! other->chain->masterpool_line_pool,
            "manager allocated pools before all chains passed validation");
    require(! chain->finalized && chain->masterpool_line_pool == NULL, "validation ran after pool allocation");
    ++validations;
    return false;
}

static void testTopologyValidationRefusal(void)
{
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    node_manager_config_t *cfg   = createNodeManagerConfig(NULL);
    tunnel_t              *other = configuredTunnel(cfg, makeOptionalTransparentNode("accepted"), 0, 0);
    tunnel_t *t    = configuredTunnel(cfg, makeOptionalTransparentNode("refused"), sizeof(refusal_state_t), 32);
    tunnel_t *sink = configuredTunnel(cfg, makeOptionalTransparentNode("sink"), 0, 0);
    configuredNext(t, sink);
    refusal_state_t *state = tunnelGetState(t);
    state->other           = other;
    state->entry           = other;
    t->onDescribe          = describeRefusedOutput;
    t->onValidateTopology  = refuseSolvedTopology;
    freezeNodeMap(cfg);
    tunnel_t *roots[] = {t, sink, other};
    validations       = 0;
    require(! buildTunnelChains(cfg, roots, ARRAY_SIZE(roots)), "manager accepted refused topology");
    require(wwStartupContextEnd(&startup).exit_code == 1 && validations == 1, "validator did not refuse startup");
    require(vec_chains_t_size(&cfg->chains) == 0, "manager published chains after validation refusal");
    require(state->entry == other, "failed validator did not restore the original entry");
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        requireDetached(roots[i]);
    nodemanagerDestroyConfig(cfg);
}

static void testConflictingPredecessors(void)
{
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    node_manager_config_t *cfg  = createNodeManagerConfig(NULL);
    tunnel_t              *a    = configuredTunnel(cfg, makeOptionalTransparentNode("a"), 0, 0);
    tunnel_t              *b    = configuredTunnel(cfg, makeOptionalTransparentNode("b"), 0, 0);
    tunnel_t              *sink = configuredTunnel(cfg, makeOptionalTransparentNode("sink"), 0, 0);
    configuredNext(a, sink);
    configuredNext(b, sink);
    freezeNodeMap(cfg);
    tunnel_t *roots[] = {a, sink, b};
    require(! buildTunnelChains(cfg, roots, ARRAY_SIZE(roots)), "accepted two ordinary predecessors");
    require(wwStartupContextEnd(&startup).exit_code == 1 && vec_chains_t_size(&cfg->chains) == 0,
            "conflicting links left partial chains in the config");
    for (size_t i = 0; i < ARRAY_SIZE(roots); ++i)
        requireDetached(roots[i]);
    nodemanagerDestroyConfig(cfg);
}

static node_t makeDisturberNode(const char *name)
{
    node_t node = {
        .name                  = (char *) name,
        .type                  = (char *) "Disturber",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    return node;
}

static node_t makeDomainResolverNode(const char *name)
{
    node_t node = {
        .name                  = (char *) name,
        .type                  = (char *) "DomainResolver",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    return node;
}

static node_t makeStreamHead(const node_t *next)
{
    return (node_t) {.type                  = (char *) "TestHead",
                     .name                  = (char *) "head",
                     .hash_name             = 1,
                     .next                  = next->name,
                     .hash_next             = next->hash_name,
                     .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                     .layer_group           = kNodeLayer4,
                     .layer_group_prev_node = kNodeLayerNone,
                     .layer_group_next_node = kNodeLayer4Stream};
}

static node_t makeTail(enum node_layer_group input, unsigned splice_flags)
{
    return (node_t) {.type                  = (char *) "TestTail",
                     .name                  = (char *) "tail",
                     .hash_name             = 3,
                     .flags                 = kNodeFlagChainEnd | splice_flags,
                     .layer_group           = input & kNodeLayerAnything,
                     .layer_group_next_node = kNodeLayerNone,
                     .layer_group_prev_node = input};
}

static void absorbSignal(tunnel_t *self, line_t *line)
{
    discard self;
    discard line;
}

static void testRetryRegistrations(void)
{
    testCaseSet("normal retries and packet callbacks coexist without a flow mode");
    node_t sink      = makeTail(kNodeLayer4Stream, kNodeFlagNone);
    node_t middle    = makeLoggerTunnelNode("relay");
    middle.hash_name = 2;
    middle.next      = sink.name;
    middle.hash_next = sink.hash_name;
    node_t    source = makeStreamHead(&middle);
    tunnel_t *head   = adapterCreate(&source, 0, 0, kAdapterChainHead);
    tunnel_t *relay  = tunnelCreate(&middle, 0, 0);
    tunnel_t *tail   = adapterCreate(&sink, 0, 0, kAdapterChainEnd);
    require(head != NULL && relay != NULL && tail != NULL, "could not create flow registration fixtures");
    tunnel_t *roots[] = {head, relay, tail};

    head->onRetryUpstream    = absorbSignal;
    tail->onRetryDownstream  = absorbSignal;
    relay->onRetryUpstream   = absorbSignal;
    relay->onRetryDownstream = absorbSignal;
    head->fnPacketPauseD     = absorbSignal;
    tail->fnPacketResumeU    = absorbSignal;
    tunnel_chain_t *chain    = assembleOneChain(roots, ARRAY_SIZE(roots), 1);
    tunnelchainDestroy(chain);
    tunnelDestroy(head);
    tunnelDestroy(relay);
    tunnelDestroy(tail);
}

typedef struct
{
    tunnel_layer_side_t side;
    tunnel_t           *target;
    tunnel_t           *entry;
} alternate_t;

static bool describeAlternate(tunnel_t *selector, topology_t *graph)
{
    alternate_t *alternate = tunnelGetState(selector);
    return topologyBranch(graph, selector, alternate->side, alternate->target, &alternate->entry);
}

// A selector accepts streams and emits packets or datagrams. An alternate
// carrying the input cannot reuse a target that only accepts its output.
static void testAlternateSourceSide(enum node_layer_group output, bool same_target)
{
    node_t sink        = makeTail(output, kNodeFlagNone);
    node_t other       = sink;
    other.name         = (char *) "alternate";
    other.hash_name    = 4;
    node_t    selector = {.name                  = (char *) "selector",
                          .type                  = (char *) "Converter",
                          .hash_name             = 2,
                          .next                  = sink.name,
                          .hash_next             = sink.hash_name,
                          .layer_group           = kNodeLayerAnything,
                          .layer_group_prev_node = kNodeLayer4Stream,
                          .layer_group_next_node = output};
    node_t    source   = makeStreamHead(&selector);
    tunnel_t  head     = {.node = &source};
    tunnel_t  tail     = {.node = &sink};
    tunnel_t  branch   = {.node = &other};
    tunnel_t *t        = tunnelCreate(&selector, sizeof(alternate_t), 32);
    require(t != NULL, "could not create selector");
    t->onDescribe          = describeAlternate;
    alternate_t *alternate = tunnelGetState(t);
    alternate->target      = same_target ? &tail : &branch;
    tunnel_t    *roots[]   = {t, &head, &tail, &branch};
    const size_t count     = same_target ? 3 : 4;

    alternate->side = kTunnelLayerSidePrev;
    requireTopologyRefused(roots, count);
    require(! alternate->entry, "rejected branch published its resolved target");

    alternate->side       = kTunnelLayerSideNext;
    tunnel_chain_t *chain = assembleOneChain(roots, count, 1);
    require(t->next == &tail && alternate->entry == alternate->target && alternate->entry->prev == t,
            "compatible alternate lost its return path or changed the ordinary output");
    tunnelchainDestroy(chain);
    tunnelDestroy(t);
}

static bool describeFullBranch(tunnel_t *head, topology_t *graph)
{
    tunnel_t *alternate = *(tunnel_t **) tunnelGetState(head);
    return topologyBranch(graph, head, kTunnelLayerSideNext, alternate, NULL);
}

static void testFullChainSolvingAndIndexing(bool branched)
{
    testCaseSet(branched ? "256-node branch solving and indexing" : "256-node path solving and indexing");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    node_manager_config_t *cfg = createNodeManagerConfig(NULL);
    tunnel_t              *tunnels[256];
    for (uint16_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        char name[32];
        snprintf(name, sizeof(name), "full-chain-node-%u", (unsigned) i);
        node_t node                = makeLoggerTunnelNode(name);
        node.flags                 = kNodeFlagSupportsSplice;
        node.required_padding_left = 1;
        if (i == 0)
        {
            node.flags |= kNodeFlagChainHead;
            node.layer_group           = kNodeLayer4;
            node.layer_group_prev_node = kNodeLayerNone;
            node.layer_group_next_node = kNodeLayer4;
        }
        else if (i == 255 || (branched && i == 127))
        {
            node.flags |= kNodeFlagChainEnd;
            node.layer_group           = kNodeLayer4;
            node.layer_group_prev_node = kNodeLayer4;
            node.layer_group_next_node = kNodeLayerNone;
        }
        tunnels[i] = configuredTunnel(cfg, node, i == 0 && branched ? sizeof(tunnel_t *) : 0, 32);
        if (branched && i == 128)
        {
            *(tunnel_t **) tunnelGetState(tunnels[0]) = tunnels[i];
            tunnels[0]->onDescribe                    = describeFullBranch;
        }
        else if (i != 0)
        {
            configuredNext(tunnels[i - 1], tunnels[i]);
        }
    }
    freezeNodeMap(cfg);
    require(buildTunnelChains(cfg, tunnels, ARRAY_SIZE(tunnels)), "full layer-solving chain was rejected");
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "full chain finalization failed");
    require(vec_chains_t_size(&cfg->chains) == 1, "full chain was split");
    tunnel_chain_t *chain = *vec_chains_t_at(&cfg->chains, 0);
    require(chain->tunnels.len == 256 && chain->layer_solution_ready, "full chain layer validation failed");
    require(chain->layer_relations_count == (branched ? 1 : 0), "full-chain branch relation was lost");
    require(chain->finalized && ! chain->contains_packet_node, "full stream chain was not finalized as a stream");
    require(chain->sum_line_state_size == 256 * 32 && chain->sum_padding_left == 256,
            "full chain requirements were truncated");
    for (uint16_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        const uint16_t index = tunnels[i]->chain_index;
        require(tunnels[i]->chain == chain && index < chain->tunnels.len && chain->tunnels.tuns[index] == tunnels[i] &&
                    tunnels[i]->lstate_offset == index * 32,
                "full chain indexing lost ownership, index, or state offset");
        require(chain->resolved_prev_layer[index] == (i == 0 ? kLayerDomainEmpty : kLayerDomainL4),
                "full chain previous edge resolved to the wrong layer");
        const bool tail = i == 255 || (branched && i == 127);
        require(chain->resolved_next_layer[index] == (tail ? kLayerDomainEmpty : kLayerDomainL4),
                "full chain next edge resolved to the wrong layer");
    }
    nodemanagerDestroyConfig(cfg);
}

static void testValidLoggerTunnelL3toL3(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_log  = makeLoggerTunnelNode("logger");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_log  = {.node = &n_log};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_log);
    bindTunnels(&t_log, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_log);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_log.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "LoggerTunnel in L3 chain was rejected");
    require(chain.resolved_next_layer[0] == kLayerDomainL3, "head next not L3");
    require(chain.resolved_prev_layer[1] == kLayerDomainL3, "logger prev not L3");
    require(chain.resolved_next_layer[1] == kLayerDomainL3, "logger next not L3");
    require(chain.resolved_prev_layer[2] == kLayerDomainL3, "tail prev not L3");
}

static void testValidLoggerTunnelL4toL4(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_log  = makeLoggerTunnelNode("logger");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_log  = {.node = &n_log};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_log);
    bindTunnels(&t_log, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_log);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_log.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "LoggerTunnel in L4 chain was rejected");
    require(chain.resolved_next_layer[0] == kLayerDomainL4, "head next not L4");
    require(chain.resolved_prev_layer[1] == kLayerDomainL4, "logger prev not L4");
    require(chain.resolved_next_layer[1] == kLayerDomainL4, "logger next not L4");
    require(chain.resolved_prev_layer[2] == kLayerDomainL4, "tail prev not L4");
}

static void testRejectLoggerTunnelL3toL4(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_log  = makeLoggerTunnelNode("logger");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_log  = {.node = &n_log};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_head, &t_log);
    bindTunnels(&t_log, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_log);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_log.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(! nodeLayerSolveChain(&chain, &status), "L3 -> LoggerTunnel -> L4 conflict was accepted");
    require(status.code == kNodeLayerSolverErrConflict, "Wrong solver error code for LoggerTunnel mismatch");
}

static void testValidConditionalSameAsStandalone(void)
{
    node_t n_log = makeOptionalTransparentNode("standalone-optional");

    tunnel_t t_log = {.node = &n_log};

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_log);
    t_log.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Standalone optional SameAs node was rejected");
}

static void testValidConditionalSameAsHead(void)
{
    node_t n_log  = makeOptionalTransparentNode("head-optional");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_log  = {.node = &n_log};
    tunnel_t t_tail = {.node = &n_tail};

    bindTunnels(&t_log, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_log);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_log.chain  = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Optional SameAs node as chain head was rejected");
    require(chain.resolved_next_layer[0] == kLayerDomainL4, "optional head next not L4");
}

static void testValidConditionalSameAsTail(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_log = makeOptionalTransparentNode("tail-optional");

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_log  = {.node = &n_log};

    bindTunnels(&t_head, &t_log);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_log);
    t_head.chain = &chain;
    t_log.chain  = &chain;

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "Optional SameAs node as chain tail was rejected");
    require(chain.resolved_prev_layer[1] == kLayerDomainL4, "optional tail prev not L4");
}

static void testRejectMiddleNodesAtBoundaries(void)
{
    // 1. Disturber placed as chain head (flags = kNodeFlagNone)
    node_t n_dist = makeDisturberNode("disturber-head");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_dist = {.node = &n_dist};
    tunnel_t t_tail = {.node = &n_tail};
    bindTunnels(&t_dist, &t_tail);

    tunnel_chain_t chain1 = {0};
    tunnelarrayInsert(&chain1.tunnels, &t_dist);
    tunnelarrayInsert(&chain1.tunnels, &t_tail);
    t_dist.chain = &chain1;
    t_tail.chain = &chain1;

    node_layer_solver_status_t status1 = {0};
    require(! nodeLayerSolveChain(&chain1, &status1), "Disturber at chain head without flag was accepted");

    // 2. DomainResolver placed as chain head (flags = kNodeFlagNone)
    node_t n_dr = makeDomainResolverNode("dr-head");

    tunnel_t t_dr = {.node = &n_dr};
    bindTunnels(&t_dr, &t_tail);

    tunnel_chain_t chain2 = {0};
    tunnelarrayInsert(&chain2.tunnels, &t_dr);
    tunnelarrayInsert(&chain2.tunnels, &t_tail);
    t_dr.chain   = &chain2;
    t_tail.chain = &chain2;

    node_layer_solver_status_t status2 = {0};
    require(! nodeLayerSolveChain(&chain2, &status2), "DomainResolver at chain head without flag was accepted");

    // 3. LoggerTunnel is a transparent observer, not a line source or sink.
    node_t n_logger = makeLoggerTunnelNode("logger-head");

    tunnel_t t_logger = {.node = &n_logger};
    bindTunnels(&t_logger, &t_tail);

    tunnel_chain_t chain3 = {0};
    tunnelarrayInsert(&chain3.tunnels, &t_logger);
    tunnelarrayInsert(&chain3.tunnels, &t_tail);
    t_logger.chain = &chain3;
    t_tail.chain   = &chain3;

    node_layer_solver_status_t status3 = {0};
    require(! nodeLayerSolveChain(&chain3, &status3), "LoggerTunnel at chain head without flag was accepted");

    node_t         n_logger_standalone = makeLoggerTunnelNode("logger-standalone");
    tunnel_t       t_logger_standalone = {.node = &n_logger_standalone};
    tunnel_chain_t chain4              = {0};
    tunnelarrayInsert(&chain4.tunnels, &t_logger_standalone);
    t_logger_standalone.chain = &chain4;

    node_layer_solver_status_t status4 = {0};
    require(! nodeLayerSolveChain(&chain4, &status4), "Standalone LoggerTunnel without flag was accepted");

    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t   n_logger_tail = makeLoggerTunnelNode("logger-tail");
    tunnel_t t_head        = {.node = &n_head};
    tunnel_t t_logger_tail = {.node = &n_logger_tail};
    bindTunnels(&t_head, &t_logger_tail);

    tunnel_chain_t chain5 = {0};
    tunnelarrayInsert(&chain5.tunnels, &t_head);
    tunnelarrayInsert(&chain5.tunnels, &t_logger_tail);
    t_head.chain        = &chain5;
    t_logger_tail.chain = &chain5;

    node_layer_solver_status_t status5 = {0};
    require(! nodeLayerSolveChain(&chain5, &status5), "LoggerTunnel at chain tail without flag was accepted");
}

static void testForbiddenNeighbors(void)
{
    testCaseSet("forbidden neighbors and standalone placement");
    node_t         tail   = makeTail(kNodeLayer4Stream, kNodeFlagSupportsSplice);
    node_t         head   = makeStreamHead(&tail);
    tunnel_chain_t chain  = {0};
    tunnel_t       source = {.node = &head, .chain = &chain};
    tunnel_t       sink   = {.node = &tail, .chain = &chain};
    bindTunnels(&source, &sink);
    tunnelarrayInsert(&chain.tunnels, &source);
    tunnelarrayInsert(&chain.tunnels, &sink);
    node_layer_solver_status_t status = {0};

    head.layer_group_next_node = kNodeLayerNone;
    require(! nodeLayerSolveChain(&chain, &status) && status.code == kNodeLayerSolverErrStructural &&
                status.primary_tunnel == &source,
            "a link to a forbidden next neighbor was accepted");
    sink.node = NULL;
    require(! nodeLayerSolveChain(&chain, &status) && status.code == kNodeLayerSolverErrStructural,
            "a forbidden link with a missing target descriptor was accepted");
    sink.node                  = &tail;
    head.layer_group_next_node = kNodeLayer4Stream;
    tail.layer_group_prev_node = kNodeLayerNone;
    require(! nodeLayerSolveChain(&chain, &status) && status.code == kNodeLayerSolverErrStructural &&
                status.primary_tunnel == &sink,
            "a link to a forbidden previous neighbor was accepted");

    tail.layer_group_prev_node = kNodeLayer4Stream;
    tail.flags                 = kNodeFlagNoChain;
    require(! nodeLayerSolveChain(&chain, &status), "a standalone-only node was allowed a neighbor");
    tail.flags |= kNodeFlagChainEnd;
    require(nodeLayerSolveChain(&chain, &status), "a standalone or terminal node was rejected as a chain end");

    tail.layer_group_next_node = kNodeLayer4Stream;
    tail.flags                 = kNodeFlagNoChain | kNodeFlagChainHead;
    require(! nodeLayerSolveChain(&chain, &status), "standalone permission allowed a head to act as a tail");
    tail.flags                 = kNodeFlagNoChain | kNodeFlagChainEnd;
    head.layer_group_prev_node = kNodeLayer4Stream;
    head.flags                 = kNodeFlagNoChain | kNodeFlagChainEnd;
    require(! nodeLayerSolveChain(&chain, &status), "standalone permission allowed a tail to act as a head");
    head.flags = kNodeFlagNoChain | kNodeFlagChainHead;
    require(nodeLayerSolveChain(&chain, &status), "valid optional boundaries were rejected");
    source.next = sink.prev = NULL;
    require(nodeLayerSolveChain(&chain, &status), "standalone placement was rejected");
    require(! tunnelIsManagerPacketInitHead(&chain, 0), "a standalone head started a packet path without an edge");
}

static void testRejectOppositeMissingSide(void)
{
    // Opposite on head node with no previous side must be strictly rejected
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "CustomBridge",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayer3 | kNodeLayerOppositePrev, // requires prev
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_tail = {.node = &n_tail};
    bindTunnels(&t_head, &t_tail);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_tail.chain = &chain;

    node_layer_solver_status_t status = {0};
    require(! nodeLayerSolveChain(&chain, &status), "OppositePrev on head without prev was accepted");
    require(status.code == kNodeLayerSolverErrRelativeMissingSide, "Wrong error code for missing Opposite side");
}

/* ========================================================================= */
/* 4. Finding 3: Malformed Metadata Matrix Tests                            */
/* ========================================================================= */

static void testMalformedMetadataMatrix(void)
{
    node_layer_solver_status_t status = {0};

    // 1. Valid base node
    node_t base = {
        .name                  = (char *) "base",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };
    require(nodeLayerValidateNodeMetadata(&base, &status), "base metadata validation failed");

    // 2. Unknown bits in layer_group
    node_t bad_lg      = base;
    bad_lg.layer_group = 0x80;
    require(! nodeLayerValidateNodeMetadata(&bad_lg, &status), "Unknown bits in layer_group did not fail");
    require(status.code == kNodeLayerSolverErrMetadataShape, "Wrong error code for bad layer_group");

    // 3. None combined with other bits in layer_group
    node_t bad_lg_none      = base;
    bad_lg_none.layer_group = kNodeLayerNone | kNodeLayer3;
    require(! nodeLayerValidateNodeMetadata(&bad_lg_none, &status),
            "None combined with layer3 in layer_group did not fail");

    // 4. Multiple relation bits in layer_group_next_node
    node_t bad_multi_rel                = base;
    bad_multi_rel.layer_group_next_node = kNodeLayerSameAsPrev | kNodeLayerOppositePrev;
    require(! nodeLayerValidateNodeMetadata(&bad_multi_rel, &status), "Multiple relation bits did not fail");

    // 5. Base bits combined with SameAs in layer_group_next_node
    node_t bad_base_same                = base;
    bad_base_same.layer_group_next_node = kNodeLayer3 | kNodeLayerSameAsPrev;
    require(! nodeLayerValidateNodeMetadata(&bad_base_same, &status), "Base plus SameAs did not fail");

    // 6. Wrong-direction relative flag (SameAsNext in next_node)
    node_t bad_dir_next                = base;
    bad_dir_next.layer_group_next_node = kNodeLayerSameAsNext;
    require(! nodeLayerValidateNodeMetadata(&bad_dir_next, &status),
            "Forward-referencing relative flag in next_node did not fail");

    // 7. Wrong-direction relative flag (SameAsPrev in prev_node)
    node_t bad_dir_prev                = base;
    bad_dir_prev.layer_group_prev_node = kNodeLayerSameAsPrev;
    require(! nodeLayerValidateNodeMetadata(&bad_dir_prev, &status),
            "Backward-referencing relative flag in prev_node did not fail");

    // 8. Bare Opposite without base layer in next_node
    node_t bad_bare_opp                = base;
    bad_bare_opp.layer_group_next_node = kNodeLayerOppositePrev;
    require(! nodeLayerValidateNodeMetadata(&bad_bare_opp, &status), "Bare Opposite without base layer did not fail");

    // A forbidden side needs the explicit None mask, with no other bits.
    node_t bad_next                = base;
    bad_next.layer_group_next_node = kNodeLayerNone | kNodeLayer4;
    require(! nodeLayerValidateNodeMetadata(&bad_next, &status), "None combined with a next layer was accepted");
    node_t bad_prev                = base;
    bad_prev.layer_group_prev_node = 0;
    require(! nodeLayerValidateNodeMetadata(&bad_prev, &status), "an omitted previous mask was accepted");
}

/* ========================================================================= */
/* 5. Finding 3: Packet Line Execution & Initialization Tests               */
/* ========================================================================= */

typedef struct test_packet_lstate_s
{
    uint32_t magic;
    uint32_t init_count;
    uint32_t payload_count;

} test_packet_lstate_t;

static void fakePacketMiddleInitU(tunnel_t *t, line_t *l)
{
    require(atomicLoadU32Relaxed(&l->allocation_refs) == 1, "manager retained the packet line during Init");
    test_packet_lstate_t *ls = lineGetState(l, t);
    ls->magic                = 0xCAFEBABE;
    ls->init_count++;
    tunnelNextUpstreamInit(t, l);
}

static input_result_t fakePacketMiddlePayloadU(tunnel_t *t, line_t *l, input_t *input)
{
    test_packet_lstate_t *ls = lineGetState(l, t);
    require(ls->magic == 0xCAFEBABE, "Payload observed zero/uninitialized line state!");
    ls->payload_count++;
    inputForward(input);
    return kInputReady;
}

static void ignoreTargetInit(tunnel_t *t, line_t *l)
{
    (void) t;
    (void) l;
}

static input_result_t fakePacketTailPayloadU(tunnel_t *t, line_t *l, input_t *input)
{
    (void) t;
    (void) l;
    require(inputStream(input) == NULL && inputHasItem(input), "packet lost its whole-item input");
    sbufDestroy(inputTake(input));
    return kInputReady;
}

/* One input is chosen at the converter, and the other is its carrier.
 * The creator feeds a merge with no static prev. Its transparent relay
 * has to see any eventual decision in both directions. */
static struct
{
    uint8_t  chosen, carrier;
    bool     fixed, delayed;
    unsigned arrivals, uploads, replies;
} transport_probe;

static void prepareCarrier(tunnel_t *t, line_t *line)
{
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (transport_probe.fixed)
    {
        require(addresscontextGetTransportOffer(destination) == kAddressContextTransportBoth,
                "capturing a fixed input changed the destination offer");
        require(tunnelSelectAndPublishTransport(t, line, transport_probe.carrier) == 0 &&
                    addresscontextGetTransportOffer(destination) == kAddressContextTransportBoth &&
                    lineCanStartWork(line, t),
                "a refused choice changed the destination or closed the caller's slot");
        require(tunnelSelectAndPublishTransport(t, line, kAddressContextTransportBoth) == transport_probe.chosen &&
                    addresscontextGetTransportOffer(destination) == transport_probe.chosen,
                "a broad selector failed to publish the receiver's fixed input kind");
    }
    else if (transport_probe.delayed)
    {
        /* Protocol inspection narrowed the live offer after Init. */
        addresscontextSetTransportOffer(destination, transport_probe.chosen);
        require(lineSelectInputTransport(t, line, transport_probe.carrier) == 0,
                "a selector ignored the live offer while the edge was undecided");
        require(lineSelectInputTransport(t, line, kAddressContextTransportBoth) == transport_probe.chosen,
                "a refused choice prevented later resolution of the pending input");
    }
    else
        require(lineSelectInputTransport(t, line, transport_probe.chosen) == transport_probe.chosen,
                "failed to resolve the incoming offer");
    addresscontextSetTransportOffer(destination, transport_probe.carrier);
    tunnelNextUpstreamInit(t, line);
}

static void initConverter(tunnel_t *t, line_t *line)
{
    if (! transport_probe.delayed)
        prepareCarrier(t, line);
}

static void initRelay(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamInit(t, line);
    tunnelMakeTransparent(t, line);
}

static void initCarrier(tunnel_t *t, line_t *line)
{
    discard t;
    /* A later node can repurpose the live destination for its own next hop. */
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), transport_probe.chosen);
}

static input_result_t convertUpload(tunnel_t *t, line_t *line, input_t *input)
{
    ++transport_probe.arrivals;
    if (transport_probe.delayed)
    {
        require(inputStream(input) == NULL && inputHasItem(input) && inputLength(input) == 0,
                "an unresolved offer lost its leading empty item or became a stream");
        if (transport_probe.arrivals == 1)
            return kInputReady;
        prepareCarrier(t, line);
    }
    stream_input_t *stream = inputStream(input);
    require((stream != NULL) == (transport_probe.chosen == kAddressContextTransportTcp),
            "upstream view used the carrier transport");
    if (stream && transport_probe.delayed)
        require(streamAvailable(stream) == 3, "pending segments lost bytes when resolved as a stream");
    while (inputHasItem(input))
        inputForward(input);
    return kInputReady;
}

static input_result_t convertReply(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    discard line;
    require((inputStream(input) != NULL) == (transport_probe.carrier == kAddressContextTransportTcp),
            "return view missed the outgoing edge's transport");
    inputForward(input);
    return kInputReady;
}

static input_result_t captureTransport(tunnel_t *t, line_t *line, input_t *input)
{
    const bool    reply    = t == line->creator;
    const uint8_t expected = reply ? transport_probe.chosen : transport_probe.carrier;
    unsigned     *count    = reply ? &transport_probe.replies : &transport_probe.uploads;
    require((inputStream(input) != NULL) == (expected == kAddressContextTransportTcp),
            "endpoint saw a different transport through a transparent merge");
    require(inputHasItem(input) && inputLength(input) == (*count == 0 ? 0U : 3U),
            "resolved transport changed the item order or boundaries");
    ++*count;
    inputDrop(input);
    return kInputReady;
}

static void exerciseInputKinds(uint8_t offer, uint8_t choice, bool fixed, bool delayed)
{
    memoryZero(&transport_probe, sizeof(transport_probe));
    transport_probe.chosen = choice;
    transport_probe.carrier =
        choice == kAddressContextTransportTcp ? kAddressContextTransportUdp : kAddressContextTransportTcp;
    transport_probe.fixed   = fixed;
    transport_probe.delayed = delayed;
    node_t    descriptor    = {.type        = (char *) "Converter",
                               .layer_group = kNodeLayer4,
                               .layer_group_prev_node =
                             fixed ? (choice == kAddressContextTransportTcp ? kNodeLayer4Stream : kNodeLayer4Datagram)
                                         : kNodeLayer4};
    tunnel_t *owner         = tunnelCreate(NULL, 0, 0);
    tunnel_t *relay         = tunnelCreate(NULL, 0, 0);
    tunnel_t *converter     = tunnelCreate(&descriptor, 0, 0);
    tunnel_t *carrier       = tunnelCreate(NULL, 0, 0);
    require(owner && relay && converter && carrier, "transport fixture construction failed");
    owner->fnPayloadD     = captureTransport;
    relay->fnInitU        = initRelay;
    converter->fnInitU    = initConverter;
    converter->fnPayloadU = convertUpload;
    converter->fnPayloadD = convertReply;
    carrier->fnInitU      = initCarrier;
    carrier->fnPayloadU   = captureTransport;
    tunnelBindUp(owner, relay);
    tunnelBind(relay, converter);
    tunnelBind(converter, carrier);
    tunnel_t       *nodes[] = {carrier, relay, owner, converter};
    tunnel_chain_t *chain   = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);
    line_t         *line    = twfObservedLine(owner);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), offer);
    tunnelNextUpstreamInit(owner, line);
    require(tunnelIsTransparentForLine(relay, line), "relay failed to retire its protocol");
    tunnelNextUpstreamPayload(owner, line, sbufCreate(0));
    if (delayed)
        require(! transport_probe.uploads && lineInputCost(line, true).charge > 0,
                "pending input failed to retain and charge an empty delivery");
    sbuf_t *body = sbufCreate(3);
    sbufAppendBytesInPlace(body, "abc", 3);
    tunnelNextUpstreamPayload(owner, line, body);
    tunnelPrevDownstreamPayload(carrier, line, sbufCreate(0));
    require(transport_probe.arrivals == 2 && transport_probe.uploads == 2 && transport_probe.replies == 1,
            "transport selection lost or repeated a delivery");
    tunnelCloseFrom(owner, line);
    require(! line->aborting && ! line->default_budget.used.charge, "transport teardown leaked retained input");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
        tunnelDestroy(nodes[i]);
}

enum
{
    kGatherChunk = 32769, // Two deliveries cannot share one 64 KiB tier.
    kGatherBytes = (12U << 20) + 1U
};

static unsigned gathered[2];

static input_result_t gatherDirection(line_t *line, input_t *input, size_t expected, bool up)
{
    stream_input_t *stream = inputStream(input);
    require(stream != NULL, "declared gather lost its stream");
    streamDiscardEmpty(stream);
    if (streamAvailable(stream) < expected)
        return kInputReady;
    if (up)
    {
        /* Grow across hundreds of fragments. A single working copy
         * fits alongside the original bytes and the reply reader. */
        const size_t   held   = lineInputCost(line, true).charge;
        const uint8_t *half   = streamPeek(stream, expected / 2);
        require(half && half[expected / 2 - 1] == (uint8_t) ((expected / 2 - 1) / kGatherChunk),
                "declared gather could not inspect the initial half");
        const uint8_t *prefix = streamPeek(stream, expected);
        require(prefix && prefix[0] == 0 && prefix[expected - 1] == (uint8_t) ((expected - 1) / kGatherChunk),
                "declared gather could not inspect the complete fragmented prefix");
        const size_t working = lineInputCost(line, true).charge;
        require(working == held + expected && line->default_budget.used.charge <= line->default_budget.limits.charge,
                "a growing gather retained more than its current prefix");
        require(streamPeek(stream, expected) && streamAvailable(stream) == expected &&
                    lineInputCost(line, true).charge == working,
                "repeat inspection allocated another full prefix or changed the cursor");
        require(streamReserveTake(stream, expected), "take reservation could not reuse the peek allowance");
    }
    sbuf_t *body = streamTakeBytes(stream, expected);
    require(body && sbufGetLength(body) == expected && sbufGetHeadroom(body) >= 64 && ! inputHasItem(input),
            "declared gather could not extract its complete padded result");
    const uint8_t *bytes = sbufGetRawPtr(body);
    for (size_t i = 0; i < expected; ++i)
        require(bytes[i] == (uint8_t) (i / kGatherChunk), "fragmented gather changed byte order");
    lineReuseBuffer(line, body);
    ++gathered[up];
    return kInputReady;
}

static input_result_t gatherUpload(tunnel_t *t, line_t *line, input_t *input)
{
    return gatherDirection(line, input, t->required_input_upstream, true);
}

static input_result_t gatherDownload(tunnel_t *t, line_t *line, input_t *input)
{
    return gatherDirection(line, input, t->required_input_downstream, false);
}

static sbuf_t *gatherFragment(line_t *line, size_t offset, size_t total)
{
    sbuf_t      *buf    = bufferpoolGetLargeBuffer(lineGetBufferPool(line));
    const size_t amount = min(total - offset, (size_t) kGatherChunk);
    require(sbufGetTotalCapacityNoPadding(buf) == 65536, "fixture lost the spare tier capacity");
    memorySet(sbufAppendSpaceInPlace(buf, amount), (uint8_t) (offset / kGatherChunk), amount);
    return buf;
}

static void exerciseDeclaredGather(void)
{
    testCaseSet("coexisting readers retain partial input across 64 KiB pool boundaries");
    node_t    descriptor = {.type = (char *) "Gather", .required_padding_left = 33};
    tunnel_t *owner      = tunnelCreate(NULL, 0, 0);
    tunnel_t *reader     = tunnelCreate(&descriptor, 0, 0);
    tunnel_t *sink       = tunnelCreate(NULL, 0, 0);
    require(owner && reader && sink, "gather fixture construction failed");
    reader->fnPayloadU                = gatherUpload;
    reader->fnPayloadD                = gatherDownload;
    reader->required_input_upstream   = kGatherBytes;
    reader->required_input_downstream = kGatherChunk + 1U;
    sink->fnInitU                     = ignoreTargetInit;
    tunnelBind(owner, reader);
    tunnelBind(reader, sink);
    tunnel_t       *nodes[] = {reader, sink, owner};
    tunnel_chain_t *chain   = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);
    line_t         *line    = twfObservedLine(owner);
    const size_t    limit   = line->default_budget.limits.charge;
    require(limit > kGatherBytes && chain->input_padding == 64, "missing gather or rounded headroom allowance");
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(owner, line);
    tunnelPrevDownstreamPayload(sink, line, gatherFragment(line, 0, reader->required_input_downstream));
    require(lineInputCost(line, false).bytes == kGatherChunk, "initial reply prefix was lost");
    for (size_t offset = 0; offset < kGatherBytes; offset += kGatherChunk)
    {
        tunnelNextUpstreamPayload(owner, line, gatherFragment(line, offset, kGatherBytes));
        require(! line->aborting && lineInputCost(line, false).bytes == kGatherChunk &&
                    ! tunnelProducerShouldYield(line, true) && line->default_budget.limits.charge == limit,
                "partial gather blocked progress, changed the reply or enlarged its live budget");
    }
    require(gathered[1] == 1 && ! gathered[0] && ! lineInputCost(line, true).charge,
            "upload completion repeated or leaked its prefix");
    tunnelPrevDownstreamPayload(sink, line, gatherFragment(line, kGatherChunk, reader->required_input_downstream));
    require(gathered[0] == 1 && ! line->default_budget.used.charge, "reply gather failed to settle its charges");
    tunnelCloseFrom(owner, line);
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    for (size_t i = 0; i < ARRAY_SIZE(nodes); ++i)
        tunnelDestroy(nodes[i]);
}

static void testInputKinds(void)
{
    testCaseSet("capture incoming transport across pending choices and conversions");
    const wid_t     saved_workers = GSTATE.workers_count;
    buffer_pool_t **saved_pools   = GSTATE.shortcut_buffer_pools;
    master_pool_t  *masters[3];
    for (size_t i = 0; i < ARRAY_SIZE(masters); ++i)
        masters[i] = masterpoolCreateWithCapacity(4);
    buffer_pool_t *pool = bufferpoolCreate(masters[0], masters[1], masters[2], 4, 65536, 32768, 4096, 4096, 4096);
    require(pool != NULL, "transport probe buffer pool construction failed");
    GSTATE.workers_count            = 1;
    GSTATE.shortcut_buffer_pools    = &pool;
    test_worker_registry_t registry = {0};
    testWorkerRegistryInstallForDispatch(&registry);
    registry.slots[0].buffer_pool = pool;
    testWorkerBindWID(0);
    exerciseDeclaredGather();
    testCaseSet("capture incoming transport across pending choices and conversions");
    for (uint8_t choice = kAddressContextTransportTcp; choice <= kAddressContextTransportUdp; ++choice)
    {
        exerciseInputKinds(choice, choice, false, false);
        exerciseInputKinds(kAddressContextTransportBoth, choice, false, false);
        exerciseInputKinds(kAddressContextTransportBoth, choice, true, false);
        exerciseInputKinds(kAddressContextTransportBoth, choice, false, true);
    }
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&registry);
    GSTATE.workers_count         = saved_workers;
    GSTATE.shortcut_buffer_pools = saved_pools;
    bufferpoolDestroy(pool);
    for (size_t i = 0; i < ARRAY_SIZE(masters); ++i)
    {
        masterpoolMakeEmpty(masters[i]);
        masterpoolDestroy(masters[i]);
    }
}

static void testPacketLineInitAndPayloadExecution(void)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TestHead",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_mid = {
        .name                  = (char *) "test-mid",
        .type                  = (char *) "TestMid",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "RawSocket",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
    };

    // The manager starts at the next node for an ordinary packet head.
    tunnel_t t_head = {.node = &n_head, .fnInitU = ignoreTargetInit, .fnPayloadU = tunnelDefaultUpstreamPayload};
    tunnel_t t_mid  = {
         .node        = &n_mid,
         .lstate_size = tunnelGetCorrectAlignedLineStateSize(sizeof(test_packet_lstate_t)),
         .fnInitU     = fakePacketMiddleInitU,
         .fnPayloadU  = fakePacketMiddlePayloadU,
    };
    tunnel_t t_tail = {.node = &n_tail, .fnInitU = ignoreTargetInit, .fnPayloadU = fakePacketTailPayloadU};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    // Reverse the storage order to exercise bootstrap by topology instead of slot number.
    tunnel_chain_t *chain = tunnelchainCreate(1);
    require(tunnelchainInsert(chain, &t_tail) && tunnelchainInsert(chain, &t_mid) && tunnelchainInsert(chain, &t_head),
            "failed to index packet chain");

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(chain, &status), "Failed to solve test packet chain");
    require(chain->contains_packet_node, "Packet chain not classified as packet chain");

    require(tunnelIsManagerPacketInitHead(chain, 2), "topological head missed in reverse array order");
    require(! tunnelIsManagerPacketInitHead(chain, 1), "middle hop chosen as packet Init head");
    require(! tunnelIsManagerPacketInitHead(chain, 0), "tail chosen as packet Init head");
    require(tunnelchainFinalize(chain) && chain->packet_lines != NULL, "packet chain did not allocate packet lines");

    line_t *pkt_line = tunnelchainGetWorkerPacketLine(chain, 0);
    require(pkt_line != NULL, "Worker 0 packet line is NULL");

    // 1. Initial line state before Init is zeroed
    test_packet_lstate_t *ls = lineGetState(pkt_line, &t_mid);
    require(ls->magic == 0, "Line state was non-zero before Init");

    // 2. Exercise the manager's actual queue, including the wake for worker 0.
    const uint32_t              saved_workers = GSTATE.workers_count;
    threadsafe_generic_pool_t **saved_wios    = GSTATE.shortcut_wios_pools;
    master_pool_t              *masters[4];
    for (size_t i = 0; i < ARRAY_SIZE(masters); ++i)
        masters[i] = masterpoolCreateWithCapacity(4);
    buffer_pool_t *pool = bufferpoolCreate(masters[0], masters[1], masters[2], 4, 8192, 4096, 1024, 4096, 4096);
    threadsafe_generic_pool_t *wios =
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(masters[3], sizeof(wio_t), 4);
    require(pool && wios, "packet startup pools missing");
    GSTATE.workers_count            = 1;
    GSTATE.shortcut_wios_pools      = &wios;
    test_worker_registry_t registry = {0};
    testWorkerRegistryInstall(&registry);
    testWorkerBindWID(0);
    worker_t *worker    = getWorker(0);
    wloop_t  *loop      = wloopCreate(0, pool, 0);
    worker->loop        = loop;
    worker->buffer_pool = pool;
    worker->wios_pool   = wios;
    mutexInit(&worker->control_mutex);
    workerMessagesInit(worker);
    require(workerMessagesOpenAdmission(worker), "could not open packet startup queue");

    node_manager_config_t config = {.chains = vec_chains_t_init()};
    require(vec_chains_t_push(&config.chains, chain), "could not register packet chain");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(initializePacketTunnels(&config), "manager failed to queue packet Init");
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "packet startup failed");
    require(ls->init_count == 0, "packet Init ran inline during startup");
    for (unsigned i = 0; i < 8; ++i)
        discard wloopProcessEvents(loop, 0);
    require(ls->init_count == 1, "Init callback did not run exactly once");
    require(ls->magic == 0xCAFEBABE, "Init callback did not initialize line state magic");

    // 3. Execute Payload callback on worker packet line
    tunnelUpstreamPayload(&t_head, pkt_line, sbufCreate(0));
    require(ls->payload_count == 1, "Payload callback did not run");
    twfBeginWorkerQuiesce(worker);
    twfDrainWorkerDispatch(worker);
    workerMessagesDestroy(worker);
    mutexDestroy(&worker->control_mutex);
    wloopDestroy(&loop);
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&registry);
    GSTATE.workers_count       = saved_workers;
    GSTATE.shortcut_wios_pools = saved_wios;
    threadsafegenericpoolDestroy(wios);
    bufferpoolDestroy(pool);
    for (size_t i = 0; i < ARRAY_SIZE(masters); ++i)
    {
        masterpoolMakeEmpty(masters[i]);
        masterpoolDestroy(masters[i]);
    }
    vec_chains_t_drop(&config.chains);

    // The chain owns the persistent packet line, but each tunnel still owns and
    // must settle its exact line-state slot before chain teardown.
    memoryZero(ls, t_mid.lstate_size);
    tunnelchainDestroy(chain);
}

/* ========================================================================= */
/* 6. Finding 3: NodeManager Seam & Cleanup Tests                            */
/* ========================================================================= */

static bool describeOutputHelper(tunnel_t *owner, topology_t *graph)
{
    return topologyAfter(graph, owner, *(tunnel_t **) tunnelGetState(owner));
}

static bool validateOutputHelper(const tunnel_t *helper)
{
    require(helper->chain->layer_solution_ready && ! helper->chain->finalized,
            "helper validation ran outside the layer validation phase");
    ++validations;
    return true;
}

static void testExpandedTopology(unsigned helper_splice_flags, bool packet_chain)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TestHead",
        .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
        .layer_group           = packet_chain ? kNodeLayer3 : kNodeLayer4,
        .layer_group_next_node = packet_chain ? kNodeLayer3 : kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_inserted = {
        .name                  = (char *) "inserted",
        .type                  = (char *) (packet_chain ? "Transparent" : "L4Converter"),
        .flags                 = helper_splice_flags,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = packet_chain ? kNodeLayerSameAsPrev : kNodeLayer4Stream,
        .layer_group_prev_node = packet_chain ? kNodeLayerSameAsNext : kNodeLayer4Datagram,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TestTail",
        .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
        .layer_group           = packet_chain ? kNodeLayer3 : kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = packet_chain ? kNodeLayer3 : kNodeLayer4Stream,
    };

    n_head.hash_name = 1;
    n_head.next      = n_tail.name;
    n_head.hash_next = n_tail.hash_name = 2;
    tunnel_t *head                      = tunnelCreate(&n_head, sizeof(tunnel_t *), 0);
    tunnel_t *helper                    = tunnelCreate(&n_inserted, 0, 0);
    tunnel_t  tail                      = {.node = &n_tail};
    require(head != NULL && helper != NULL, "failed to create topology fixture");
    *(tunnel_t **) tunnelGetState(head) = helper;
    head->onDescribe                    = describeOutputHelper;
    helper->onValidateTopology          = validateOutputHelper;

    validations             = 0;
    tunnel_t       *roots[] = {&tail, head};
    tunnel_chain_t *chain   = assembleOneChain(roots, ARRAY_SIZE(roots), 1);
    require(chain->tunnels.len == 3 && head->next == helper && helper->prev == head && helper->next == &tail &&
                tail.prev == helper,
            "private helper was omitted from the flow path");
    const uint16_t index = helper->chain_index;
    require(index < chain->tunnels.len && chain->tunnels.tuns[index] == helper && index != head->chain_index &&
                index != tail.chain_index,
            "stateless helper did not get a distinct slot");
    require(validations == 1, "helper validation did not run exactly once");
    const uint8_t expected_layer = packet_chain ? kLayerDomainL3 : kLayerDomainL4;
    require(chain->resolved_prev_layer[index] == expected_layer && chain->resolved_next_layer[index] == expected_layer,
            "expanded tunnel resolved to the wrong layer");
    require(chain->contains_packet_node == packet_chain, "expanded chain has the wrong packet classification");
    require(! chain->supports_splice, "solved but unfinalized chain advertised splice support");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    require(tunnelchainFinalize(chain), "expanded chain failed to finalize");
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "expanded chain failed startup");
    require(
        chain->finalized && chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! packet_chain &&
                                                       helper_splice_flags == kNodeFlagSupportsSplice),
        "final splice support ignored runtime policy, platform support, packet classification, or the inserted helper");
    require((tunnelchainGetWorkerPacketLine(chain, 0) != NULL) == packet_chain, "incorrect packet line allocation");
    tunnelchainDestroy(chain);
    tunnelDestroy(head);
    tunnelDestroy(helper);
}

static void testChainSpliceCapability(void)
{
    // Missing support and explicit blockers at every part of a full chain.
    const struct
    {
        int      index;
        unsigned flags;
    } cases[] = {{-1, kNodeFlagNone},
                 {0, kNodeFlagNone},
                 {32, kNodeFlagNone},
                 {63, kNodeFlagNone},
                 {64, kNodeFlagNone},
                 {127, kNodeFlagNone},
                 {128, kNodeFlagNone},
                 {191, kNodeFlagNone},
                 {192, kNodeFlagNone},
                 {255, kNodeFlagNone},
                 {0, kNodeFlagBlocksSplice},
                 {32, kNodeFlagBlocksSplice},
                 {63, kNodeFlagBlocksSplice},
                 {64, kNodeFlagBlocksSplice},
                 {127, kNodeFlagBlocksSplice},
                 {128, kNodeFlagBlocksSplice},
                 {191, kNodeFlagBlocksSplice},
                 {192, kNodeFlagBlocksSplice},
                 {255, kNodeFlagBlocksSplice},
                 {0, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {32, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {63, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {64, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {127, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {128, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {191, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {192, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice},
                 {255, kNodeFlagSupportsSplice | kNodeFlagBlocksSplice}};
    for (size_t test = 0; test < ARRAY_SIZE(cases); ++test)
    {
        node_t          nodes[kMaxChainLen]   = {0};
        tunnel_t       *tunnels[kMaxChainLen] = {0};
        tunnel_chain_t *chain                 = tunnelchainCreate(0);
        require(chain != NULL, "failed to create splice-capability chain");
        require(! chain->supports_splice, "new chain advertised splice support");
        for (uint16_t i = 0; i < kMaxChainLen; ++i)
        {
            nodes[i].type  = (char *) "SpliceTest";
            nodes[i].flags = i == cases[test].index ? cases[test].flags : kNodeFlagSupportsSplice;
            tunnels[i]     = tunnelCreate(&nodes[i], 0, 0);
            require(tunnels[i] != NULL, "failed to create splice-capability tunnel");
            tunnelchainInsert(chain, tunnels[i]);
        }
        require(! chain->supports_splice, "chain advertised splice support during assembly");
        tunnelchainFinalize(chain);
        require(chain->finalized &&
                    chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && cases[test].index < 0),
                "splice capability ignored runtime policy or a node in the full chain");
        tunnelchainDestroy(chain);
        for (uint16_t i = 0; i < kMaxChainLen; ++i)
        {
            tunnelDestroy(tunnels[i]);
        }
    }

    tunnel_chain_t *empty = tunnelchainCreate(0);
    require(empty != NULL, "failed to create empty splice-capability chain");
    tunnelchainFinalize(empty);
    require(empty->finalized && ! empty->supports_splice, "empty chain advertised splice support");
    tunnelchainDestroy(empty);
}

#ifdef WW_TEST_REAL_TCP_MUX_NODES
static void testRealTcpMuxSpliceCapability(void)
{
    node_t head      = nodeTcpListenerGet();
    node_t muxclient = nodeMuxClientGet();
    node_t muxserver = nodeMuxServerGet();
    node_t tail      = nodeTcpConnectorGet();

    require((head.flags & kNodeFlagSupportsSplice) != 0, "TcpListener lost splice capability");
    require((muxclient.flags & kNodeFlagSupportsSplice) != 0, "MuxClient does not advertise splice capability");
    require((muxserver.flags & kNodeFlagSupportsSplice) != 0, "MuxServer does not advertise splice capability");
    require((tail.flags & kNodeFlagSupportsSplice) != 0, "TcpConnector lost splice capability");
    require((muxclient.flags & kNodeFlagPreferLargeTcpBuffers) != 0, "MuxClient lost its TCP buffer preference");
    require((muxserver.flags & kNodeFlagPreferLargeTcpBuffers) != 0, "MuxServer lost its TCP buffer preference");
    require(muxclient.required_padding_left == 16 && muxserver.required_padding_left == 8,
            "Mux splice capability changed its framing padding budgets");

    tunnel_t t_head      = {.node = &head};
    tunnel_t t_muxclient = {.node = &muxclient};
    tunnel_t t_muxserver = {.node = &muxserver};
    tunnel_t t_tail      = {.node = &tail};
    bindTunnels(&t_head, &t_muxclient);
    bindTunnels(&t_muxclient, &t_muxserver);
    bindTunnels(&t_muxserver, &t_tail);

    tunnel_chain_t *chain = tunnelchainCreate(0);
    require(chain != NULL, "failed to create real TCP/Mux splice-capability chain");
    tunnelchainInsert(chain, &t_head);
    tunnelchainInsert(chain, &t_muxclient);
    tunnelchainInsert(chain, &t_muxserver);
    tunnelchainInsert(chain, &t_tail);
    tunnelchainFinalize(chain);
    require(chain->finalized && chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled),
            "real TCP/Mux chain ignored platform or misc.splice capability gating");
    tunnelchainDestroy(chain);

    memoryFree(head.type);
    memoryFree(muxclient.type);
    memoryFree(muxserver.type);
    memoryFree(tail.type);
}

#endif

#ifdef WW_TEST_ROUTER_SPLICE_NODES
static void testRouterSpliceCapability(void)
{
    node_t nodes[] = {nodeRouterGet(), nodeSniffRouterGet()};
    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        require(nodes[i].flags == (kNodeFlagSupportsSplice | kNodeFlagStreamRelay),
                "router lost splice or stream relay capability");
        for (unsigned blocked = 0; blocked < 3; ++blocked)
        {
            node_t   default_node = {.type = (char *) "default", .flags = kNodeFlagSupportsSplice};
            node_t   branch_node  = {.type  = (char *) "branch",
                                     .flags = blocked == 0   ? kNodeFlagSupportsSplice
                                              : blocked == 1 ? kNodeFlagNone
                                                             : kNodeFlagSupportsSplice | kNodeFlagBlocksSplice};
            tunnel_t router       = {.node = &nodes[i]};
            tunnel_t next         = {.node = &default_node};
            tunnel_t branch       = {.node = &branch_node};
            bindTunnels(&router, &next);
            branch.prev           = &router;
            tunnel_chain_t *chain = tunnelchainCreate(0);
            require(chain != NULL, "create router capability chain");
            tunnelchainInsert(chain, &router);
            tunnelchainInsert(chain, &next);
            tunnelchainInsert(chain, &branch);
            tunnelchainFinalize(chain);
            require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && blocked == 0),
                    "router eligibility ignored platform, misc.splice or an unselected branch");
            tunnelchainDestroy(chain);
        }
        memoryFree(nodes[i].type);
    }
}
#endif

#ifdef WW_TEST_SOCKS_SPLICE_NODES
static void testSocksSpliceCapability(void)
{
    node_t nodes[]  = {nodeSocks5ClientGet(), nodeSocks5ServerGet()};
    node_t resolver = nodeDomainResolverGet();
    require((resolver.flags & kNodeFlagSupportsSplice) != 0, "SOCKS resolver lost splice capability");
    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        require(nodes[i].flags == kNodeFlagSupportsSplice && nodes[i].required_padding_left == 4 + 1 + UINT8_MAX + 2,
                "SOCKS splice or UDP framing metadata changed");
        for (unsigned blocked = 0; blocked < 3; ++blocked)
        {
            node_t   head_node   = {.type = (char *) "head", .flags = kNodeFlagSupportsSplice};
            node_t   tail_node   = {.type = (char *) "tail", .flags = kNodeFlagSupportsSplice};
            node_t   helper_node = resolver;
            unsigned flags       = blocked == 0   ? kNodeFlagSupportsSplice
                                   : blocked == 1 ? kNodeFlagNone
                                                  : kNodeFlagBlocksSplice;
            if (i == 0)
                helper_node.flags = flags;
            else
                tail_node.flags = flags;
            tunnel_t head   = {.node = &head_node};
            tunnel_t helper = {.node = &helper_node};
            tunnel_t socks  = {.node = &nodes[i]};
            tunnel_t tail   = {.node = &tail_node};
            bindTunnels(&head, i == 0 ? &helper : &socks);
            if (i == 0)
                bindTunnels(&helper, &socks);
            bindTunnels(&socks, &tail);
            tunnel_chain_t *chain = tunnelchainCreate(0);
            require(chain != NULL, "create SOCKS capability chain");
            tunnelchainInsert(chain, &head);
            if (i == 0)
                tunnelchainInsert(chain, &helper);
            tunnelchainInsert(chain, &socks);
            tunnelchainInsert(chain, &tail);
            tunnelchainFinalize(chain);
            require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && blocked == 0),
                    "SOCKS eligibility ignored helper, neighbor, platform or misc.splice gating");
            tunnelchainDestroy(chain);
        }
        memoryFree(nodes[i].type);
    }
    memoryFree(resolver.type);
}
#endif

#ifdef WW_TEST_FRAMED_SPLICE_NODES
static void testFramedSpliceCapability(void)
{
    node_t nodes[] = {nodeHeaderServerGet(), nodeKeepAliveClientGet(), nodeKeepAliveServerGet()};
    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        require(nodes[i].flags == kNodeFlagSupportsSplice && nodes[i].required_padding_left == (i == 0 ? 0 : 5),
                "HeaderServer or KeepAlive splice metadata changed");
        for (unsigned blocked = 0; blocked < 2; ++blocked)
        {
            node_t   head_node = {.type = (char *) "head", .flags = kNodeFlagSupportsSplice};
            node_t   tail_node = {.type = (char *) "tail", .flags = blocked ? kNodeFlagNone : kNodeFlagSupportsSplice};
            tunnel_t head = {.node = &head_node}, middle = {.node = &nodes[i]}, tail = {.node = &tail_node};
            bindTunnels(&head, &middle);
            bindTunnels(&middle, &tail);
            tunnel_chain_t *chain = tunnelchainCreate(0);
            require(chain != NULL, "create framed capability chain");
            tunnelchainInsert(chain, &head);
            tunnelchainInsert(chain, &middle);
            tunnelchainInsert(chain, &tail);
            tunnelchainFinalize(chain);
            require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! blocked),
                    "framed eligibility ignored neighbor, platform or misc.splice gating");
            tunnelchainDestroy(chain);
        }
        memoryFree(nodes[i].type);
    }
}
#endif

#ifdef WW_TEST_REVERSE_SERVER_SPLICE
static void testReverseServerSpliceCapability(void)
{
    node_t node        = nodeReverseServerGet();
    node_t bridge_node = nodeBridgeGet();
    require(node.flags == kNodeFlagSupportsSplice, "ReverseServer lost splice capability");
    for (unsigned blocked = 0; blocked < 2; ++blocked)
    {
        tunnel_t *child = tunnelCreate(&node, 0, 0);
        require(child != NULL, "construct ReverseServer child");
        tunnel_t *entry = pipetunnelCreate(child);
        require(entry != NULL, "construct ReverseServer pipe wrapper");
        tunnel_t bridge  = {.node = &bridge_node};
        node_t   blocker = makeTail(kNodeLayer4Stream, kNodeFlagBlocksSplice);
        tunnel_t tail    = {.node = &blocker};
        node.name        = (char *) "reverse";
        node.hash_name   = 2;
        node.next = bridge_node.name = (char *) "bridge";
        node.hash_next = bridge_node.hash_name = 4;
        bridge_node.next                       = blocked ? blocker.name : NULL;
        bridge_node.hash_next                  = blocked ? blocker.hash_name : 0;
        node_t          source                 = makeStreamHead(&node);
        tunnel_t        head                   = {.node = &source};
        tunnel_t       *roots[]                = {&head, entry, &bridge, &tail};
        tunnel_chain_t *chain                  = assembleOneChain(roots, blocked ? 4 : 3, 0);
        require(chain->tunnels.len == 4 + blocked && entry->node == child->node && entry->next == child &&
                    child->next == &bridge && entry->chain_index != child->chain_index,
                "pipe wrapper and child did not retain both slots and the configured successor");
        require(tunnelchainFinalize(chain), "ReverseServer chain failed to finalize");
        require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! blocked),
                "ReverseServer expanded-chain splice gating changed");
        tunnelchainDestroy(chain);
        pipetunnelDestroy(entry, wwLifecycleStartupRollback());
    }
    memoryFree(node.type);
    memoryFree(bridge_node.type);
}
#endif

#ifdef WW_TEST_HALFDUPLEX_SPLICE_NODES
static void testHalfDuplexSpliceCapability(void)
{
    node_t         nodes[] = {nodeHalfDuplexClientGet(), nodeHalfDuplexServerGet()};
    const unsigned flags[] = {kNodeFlagSupportsSplice, kNodeFlagChainEnd | kNodeFlagSupportsSplice};
    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        require(nodes[i].flags == flags[i] && nodes[i].required_padding_left == (i == 0 ? 17 : 0),
                "HalfDuplex metadata changed");
        for (unsigned blocked = 0; blocked < 2; ++blocked)
        {
            tunnel_t *child = tunnelCreate(&nodes[i], 0, 0);
            require(child != NULL, "construct HalfDuplex child");
            tunnel_t *entry    = i == 1 ? pipetunnelCreate(child) : child;
            node_t    neighbor = makeTail(kNodeLayer4Stream, blocked ? kNodeFlagBlocksSplice : kNodeFlagSupportsSplice);
            tunnel_t *next     = tunnelCreate(&neighbor, 0, 0);
            require(entry != NULL && next != NULL, "construct HalfDuplex path");
            nodes[i].name           = (char *) "half";
            nodes[i].hash_name      = 2;
            nodes[i].next           = neighbor.name;
            nodes[i].hash_next      = neighbor.hash_name;
            node_t          source  = makeStreamHead(&nodes[i]);
            tunnel_t        head    = {.node = &source};
            tunnel_t       *roots[] = {next, entry, &head};
            tunnel_chain_t *chain   = assembleOneChain(roots, ARRAY_SIZE(roots), 0);
            require(child->next == next, "HalfDuplex successor did not follow the child");
            require(chain->tunnels.len == (i == 1 ? 4 : 3), "server wrapper missing from expanded chain");
            require(tunnelchainFinalize(chain), "HalfDuplex chain failed to finalize");
            require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! blocked),
                    "HalfDuplex expanded chain ignored splice gates");
            tunnelchainDestroy(chain);
            if (i == 1)
                pipetunnelDestroy(entry, wwLifecycleStartupRollback());
            else
                tunnelDestroy(child);
            tunnelDestroy(next);
        }
        memoryFree(nodes[i].type);
    }
}
#endif

#ifdef WW_TEST_EASY_SPLICE_NODES
static void testEasyNodeSpliceCapability(void)
{
    node_t         nodes[] = {nodeHeaderClientGet(),
                              nodeBridgeGet(),
                              nodeUserControllerGet(),
                              nodeBlackHoleGet(),
                              nodeReverseClientGet(),
                              nodeJunkDatagramSenderGet()};
    const unsigned flags[] = {kNodeFlagSupportsSplice,
                              kNodeFlagChainHead | kNodeFlagChainEnd | kNodeFlagSupportsSplice,
                              kNodeFlagSupportsSplice,
                              kNodeFlagChainEnd | kNodeFlagNoChain | kNodeFlagSupportsSplice,
                              kNodeFlagSupportsSplice,
                              kNodeFlagSupportsSplice};
    for (unsigned i = 0; i < sizeof(nodes) / sizeof(nodes[0]); ++i)
    {
        node_t *node = &nodes[i];
        require(node->flags == flags[i], "easy node placement/splice flags changed");
        require(node->required_padding_left == (i == 0 ? 108 : 0), "easy node padding changed");
        const bool dual = i == 1 || i == 3 || i == 5;
        require(node->layer_group == (dual ? kNodeLayerAnything : kNodeLayer4), "easy node layer changed");
        require((node->layer_group_next_node & ~kNodeLayer4QualifierMask) == (i == 3   ? kNodeLayerNone
                                                                              : i == 5 ? kNodeLayerSameAsPrev
                                                                              : dual   ? kNodeLayerAnything
                                                                                       : kNodeLayer4),
                "easy node next layer changed");
        require((node->layer_group_prev_node & ~kNodeLayer4QualifierMask) == (i == 5 ? kNodeLayerSameAsNext
                                                                              : dual ? kNodeLayerAnything
                                                                                     : kNodeLayer4),
                "easy node previous layer changed");
        for (unsigned packet = 0; packet <= (unsigned) dual; ++packet)
        {
            node_t   head = {.type                  = (char *) "source",
                             .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                             .layer_group           = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_next_node = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_prev_node = kNodeLayerNone};
            node_t   tail = {.type                  = (char *) "sink",
                             .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
                             .layer_group           = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_prev_node = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_next_node = kNodeLayerNone};
            tunnel_t a = {.node = &head}, b = {.node = node}, c = {.node = &tail};
            bindTunnels(&a, &b);
            if (i != 3)
                bindTunnels(&b, &c);
            tunnel_chain_t *chain = tunnelchainCreate(0);
            tunnelchainInsert(chain, &a);
            tunnelchainInsert(chain, &b);
            if (i != 3)
                tunnelchainInsert(chain, &c);
            node_layer_solver_status_t status = {0};
            require(nodeLayerSolveChain(chain, &status), status.message);
            tunnelchainFinalize(chain);
            require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! packet),
                    "easy node ignored final chain eligibility");
            tunnelchainDestroy(chain);
        }
        memoryFree(node->type);
    }
}
#endif

#ifdef WW_TEST_UDP_SPLICE_NODES
static void testUdpSpliceCapabilities(void)
{
    node_t nodes[] = {nodeUdpListenerGet(), nodeUdpConnectorGet(), nodeTcpUdpListenerGet(), nodeTcpUdpConnectorGet()};
    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
    {
        bool head = i == 0 || i == 2;
        require(nodes[i].flags == ((head ? kNodeFlagChainHead : kNodeFlagChainEnd) | kNodeFlagSupportsSplice),
                "UDP capability changed placement flags");
        require(nodes[i].required_padding_left == 0, "UDP capability changed padding");
        if (head)
            require(nodes[i].layer_group_prev_node == kNodeLayerNone &&
                        nodes[i].layer_group_next_node != kNodeLayerNone,
                    "UDP listener must allow only a next neighbor");
        else
            require(nodes[i].layer_group_next_node == kNodeLayerNone &&
                        nodes[i].layer_group_prev_node != kNodeLayerNone,
                    "UDP connector must allow only a previous neighbor");
        require(nodes[i].layer_group == (i == 0 ? kNodeLayerAnything : kNodeLayer4), "UDP capability changed layer");
    }
    cJSON *settings = cJSON_Parse("{\"enabled\":true}");
    require(settings != NULL, "failed to create child settings fixture");
    node_t *combined_listener    = &nodes[2];
    node_t *combined_connector   = &nodes[3];
    combined_listener->name      = combined_listener->type;
    combined_listener->hash_name = combined_listener->hash_type;
    combined_listener->next      = combined_connector->type;
    combined_listener->hash_next = combined_connector->hash_type;
    node_t children[4]           = {0};
    nodeConfigureChild(&children[0], nodeTcpListenerGet(), combined_listener, ".tcp", settings);
    nodeConfigureChild(&children[1], nodeUdpListenerGet(), combined_listener, ".udp", NULL);
    nodeConfigureChild(&children[2], nodeTcpConnectorGet(), combined_connector, ".tcp", NULL);
    nodeConfigureChild(&children[3], nodeUdpConnectorGet(), combined_connector, ".udp", NULL);
    require(children[0].node_settings_json == settings, "child configuration did not borrow settings");
    for (size_t i = 0; i < ARRAY_SIZE(children); ++i)
        require(children[i].next == NULL && children[i].hash_next == 0,
                "private descriptor inherited a configured link");
    for (unsigned blocked = 0; blocked < 2; ++blocked)
        for (unsigned packet = 0; packet < 2; ++packet)
        {
            node_t *expanded[] = {
                combined_listener, combined_connector, &children[0], &children[1], &children[2], &children[3]};
            tunnel_t *instances[6];
            children[3].flags     = kNodeFlagChainEnd | (blocked ? 0 : kNodeFlagSupportsSplice);
            tunnel_chain_t *chain = tunnelchainCreate(0);
            for (unsigned i = 0; i < 6; ++i)
            {
                instances[i] = tunnelCreate(expanded[i], 0, 0);
                require(instances[i] != NULL, "expanded wrapper fixture allocation");
                tunnelchainInsert(chain, instances[i]);
            }
            chain->contains_packet_node = packet;
            tunnelchainFinalize(chain);
            require(chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! blocked && ! packet),
                    "expanded UDP wrapper bypassed child/platform/config/packet blocker");
            tunnelchainDestroy(chain);
            for (unsigned i = 0; i < 6; ++i)
                tunnelDestroy(instances[i]);
        }
    for (unsigned i = 0; i < 4; ++i)
    {
        nodeDestroyChild(&children[i]);
        require(children[i].name == NULL && children[i].next == NULL && children[i].type == NULL &&
                    children[i].hash_name == 0 && children[i].hash_next == 0 && children[i].node_settings_json == NULL,
                "child cleanup did not clear owned identity and borrowed settings references");
    }
    require(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(settings, "enabled")),
            "child cleanup changed borrowed settings");
    cJSON_Delete(settings);

    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
        memoryFree(nodes[i].type);
}
#endif

static unsigned private_child_destroys;

static void destroyPrivateChild(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    const node_t *node = tunnelGetNode(t);
    require(context && context->scope == kWwLifecycleOwnedChildStop &&
                context->close_policy == kWwLifecycleCloseAbortive,
            "private child received the wrong lifecycle context");
    require(node->instance == t && node->name && strcmp(node->name, "parent.helper") == 0 && node->type &&
                strcmp(node->type, "Child") == 0,
            "private child lost its descriptor before destruction");
    require(cJSON_IsObject(node->node_json) &&
                cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node->node_settings_json, "enabled")),
            "private child lost its settings before destruction");
    ++private_child_destroys;
    tunnelDestroy(t);
}

static tunnel_t *createPrivateChild(node_t *node)
{
    require(node->instance == NULL, "child descriptor already had an instance at construction");
    tunnel_t *child = tunnelCreate(node, 0, 0);
    require(child != NULL, "private child fixture allocation failed");
    child->onDestroy = destroyPrivateChild;
    return child;
}

static void testPrivateChildOwnership(void)
{
    node_t owner    = {.name = (char *) "parent", .node_json = cJSON_Parse("{\"settings\":{\"enabled\":true}}")};
    cJSON *settings = cJSON_GetObjectItemCaseSensitive(owner.node_json, "settings");
    require(settings != NULL, "private child settings fixture");
    for (unsigned owned = 0; owned < 2; ++owned)
    {
        private_child_destroys = 0;
        node_t child           = {0};
        node_t descriptor      = {.type = stringDuplicate("Child"), .createHandle = createPrivateChild};
        cJSON *input           = owned ? cJSON_Duplicate(settings, true) : settings;
        nodeConfigureChild(&child, descriptor, &owner, ".helper", input);
        require(child.node_json == owner.node_json && child.node_settings_json == input &&
                    child.hash_name == calcHashBytes("parent.helper", strlen("parent.helper")),
                "private child lost its identity or borrowed configuration");
        require(nodemanagerCreateTunnelInstance(&child) && child.instance, "private child was not published");
        void (*destroy)(node_t *) = owned ? nodeDestroyChildWithOwnedSettings : nodeDestroyChild;
        destroy(&child);
        require(! child.instance && ! child.type && ! child.name && ! child.node_json && ! child.node_settings_json,
                "private child cleanup left a stale descriptor");
        destroy(&child);
        require(private_child_destroys == 1, "private child was not destroyed exactly once");
        require(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(settings, "enabled")),
                "private child cleanup released the owner's settings");
    }
    cJSON_Delete(owner.node_json);

    node_t partial = {.type = stringDuplicate("partial")};
    nodeDestroyChild(&partial);
    require(partial.type == NULL, "partial child cleanup did not clear its type");
    nodeDestroyChild(&partial);
}

static void testNodeManagerPreFinalizationChainCleanup(void)
{
    // Test that an invalid chain caught during validation records startup failure
    // and can be cleanly torn down without leaks.
    node_t n_head = {
        .name                  = (char *) "head-l3",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
    };
    node_t n_tail = {
        .name                  = (char *) "tail-l4",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
    };

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    node_manager_config_t *cfg  = createNodeManagerConfig(NULL);
    tunnel_t              *head = configuredTunnel(cfg, n_head, 0, 0);
    tunnel_t              *tail = configuredTunnel(cfg, n_tail, 0, 0);
    configuredNext(head, tail);
    freezeNodeMap(cfg);
    tunnel_t *roots[] = {tail, head};
    require(! buildTunnelChains(cfg, roots, ARRAY_SIZE(roots)), "invalid layers passed startup");
    require(wwStartupContextEnd(&startup).exit_code == 1, "layer failure was not recorded in startup context");
    require(vec_chains_t_size(&cfg->chains) == 0, "manager published an invalid chain");
    requireDetached(head);
    requireDetached(tail);
    nodemanagerDestroyConfig(cfg);
}

int main(void)
{
    testCaseSet("node_layer_validation_test");
    testValidL4Chain();
    testConfiguredL4Links();
    testAlternateSourceSide(kNodeLayer3, true);
    testAlternateSourceSide(kNodeLayer3, false);
    testAlternateSourceSide(kNodeLayer4Datagram, true);
    testAlternateSourceSide(kNodeLayer4Datagram, false);
    testInputHintMetadata();
    testValidTransparentMiddleChainL4();
    testValidTransparentMiddleChainL3();
    testValidMultiHopTransparent();
    testFullChainSolvingAndIndexing(false);
    testFullChainSolvingAndIndexing(true);
    testTopologyValidationRefusal();
    testRetryRegistrations();
    testConflictingPredecessors();
    testUnfixedLayerRelations();
    testValidOppositeLayerChainL3toL4();
    testValidOppositeLayerChainL4toL3();
    testValidBridgeSameLayerL3();
    testValidBridgeSameLayerL4();
    testRejectBridgeMixedLayerL3L4();
    testRejectBridgeMixedLayerAcrossTransparent();
    testBridgeRelationsAcrossPaths();
    testValidLoggerTunnelL3toL3();
    testValidLoggerTunnelL4toL4();
    testRejectLoggerTunnelL3toL4();
    testValidConditionalSameAsStandalone();
    testValidConditionalSameAsHead();
    testValidConditionalSameAsTail();
    testRejectMiddleNodesAtBoundaries();
    testForbiddenNeighbors();
    testRejectOppositeMissingSide();
    testMalformedMetadataMatrix();
    testPacketLineInitAndPayloadExecution();
    testInputKinds();
    const bool saved_splice_disabled = GSTATE.splice_disabled;
    for (unsigned int disabled = 0; disabled < 2; ++disabled)
    {
        GSTATE.splice_disabled = disabled != 0;
        testExpandedTopology(kNodeFlagNone, false);
        testExpandedTopology(kNodeFlagSupportsSplice, false);
        testExpandedTopology(kNodeFlagBlocksSplice, false);
        testExpandedTopology(kNodeFlagSupportsSplice | kNodeFlagBlocksSplice, false);
        testExpandedTopology(kNodeFlagNone, true);
        testExpandedTopology(kNodeFlagSupportsSplice, true);
        testChainSpliceCapability();
#ifdef WW_TEST_FRAMED_SPLICE_NODES
        testFramedSpliceCapability();
#endif
#ifdef WW_TEST_SOCKS_SPLICE_NODES
        testSocksSpliceCapability();
#endif
#ifdef WW_TEST_REVERSE_SERVER_SPLICE
        testReverseServerSpliceCapability();
#endif
#ifdef WW_TEST_ROUTER_SPLICE_NODES
        testRouterSpliceCapability();
#endif
#ifdef WW_TEST_UDP_SPLICE_NODES
        testUdpSpliceCapabilities();
#endif
#ifdef WW_TEST_EASY_SPLICE_NODES
        testEasyNodeSpliceCapability();
#endif
#ifdef WW_TEST_REAL_TCP_MUX_NODES
        testRealTcpMuxSpliceCapability();
#endif
    }
#ifdef WW_TEST_HALFDUPLEX_SPLICE_NODES
    for (unsigned disabled = 0; disabled < 2; ++disabled)
    {
        GSTATE.splice_disabled = disabled != 0;
        testHalfDuplexSpliceCapability();
    }
#endif
    GSTATE.splice_disabled = saved_splice_disabled;
    testPrivateChildOwnership();
    testNodeManagerPreFinalizationChainCleanup();

    printf("ALL node_layer_validation unit tests passed successfully!\n");
    return 0;
}
