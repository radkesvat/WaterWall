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

#include "fixtures/worker_registry_fixture.h"
#include "node_builder/input_hints.h"
#include "test_assert.h"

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

#include "managers/node_manager.c" // NOLINT: exercises private validateTunnelChains and initializePacketTunnels


static void bindTunnels(tunnel_t *from, tunnel_t *to)
{
    from->next = to;
    to->prev   = from;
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid = {
        .name                  = (char *) "mid",
        .type                  = (char *) "TlsClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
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

static void testConfiguredL4Links(void)
{
    node_t source = {
        .name                  = (char *) "source",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4Stream,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .hash_next             = 1,
    };
    node_t helper = {
        .name                  = (char *) "helper",
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t sink = {
        .name                  = (char *) "sink",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4Datagram,
        .can_have_prev         = true,
    };
    tunnel_chain_t chain   = {0};
    tunnel_t       from    = {.node = &source, .chain = &chain};
    tunnel_t       between = {.node = &helper, .chain = &chain};
    tunnel_t       to      = {.node = &sink, .chain = &chain};
    sink.instance          = &to;

    bindTunnels(&from, &between);
    bindTunnels(&between, &to);
    tunnelarrayInsert(&chain.tunnels, &from);
    tunnelarrayInsert(&chain.tunnels, &between);
    tunnelarrayInsert(&chain.tunnels, &to);

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "coarse solve refused compatible L4 layers");
    require(nodeLayerValidateL4Link(&from, &between, &status), "bare L4 helper did not admit stream");
    require(nodeLayerValidateL4Link(&between, &to, &status), "bare L4 helper did not admit datagram");
    require(! nodeLayerValidateL4Link(&from, &to, &status), "accepted mismatched configured L4 sides");
    require(status.code == kNodeLayerSolverErrConflict && status.primary_tunnel == &from &&
                status.secondary_tunnel == &to && strstr(status.message, "source.next supports stream") != NULL &&
                strstr(status.message, "sink.prev supports datagram") != NULL,
            "configured mismatch diagnostic did not identify both sides and kinds");

    node_manager_config_t config = {0};
    require(map_node_t_insert(&config.node_map, source.hash_next, &sink).inserted, "could not add config target");
    tunnel_t            *configured[] = {&from, &to};
    ww_startup_context_t startup      = {0};
    wwStartupContextBegin(&startup);
    validateConfiguredL4Links(&config, configured, ARRAY_SIZE(configured));
    require(wwStartupContextEnd(&startup).exit_code == 1, "startup accepted mismatch behind a private helper");

    source.layer_group_next_node = kNodeLayer4;
    wwStartupContextBegin(&startup);
    validateConfiguredL4Links(&config, configured, ARRAY_SIZE(configured));
    require(wwStartupContextEnd(&startup).exit_code == 0, "startup refused a broad L4 source");
    map_node_t_drop(&config.node_map);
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
        .can_have_prev         = true,
    };

    for (unsigned i = 0; i < ARRAY_SIZE(hints); ++i)
    {
        node_t *hint = &hints[i];
        require(hint->flags == kNodeFlagChainHead && ! hint->can_have_prev && hint->can_have_next,
                "input hint does not describe a chain head");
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid = {
        .name                  = (char *) "mid",
        .type                  = (char *) "ObfuscatorClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid = {
        .name                  = (char *) "mid",
        .type                  = (char *) "ObfuscatorClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid1 = {
        .name                  = (char *) "mid1",
        .type                  = (char *) "Disturber",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_mid2 = {
        .name                  = (char *) "mid2",
        .type                  = (char *) "SpeedLimit",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid = {
        .name                  = (char *) "bridge",
        .type                  = (char *) "ConnectionToPackets",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything | kNodeLayerOppositePrev,
        .layer_group_prev_node = kNodeLayerAnything | kNodeLayerOppositeNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid = {
        .name                  = (char *) "bridge",
        .type                  = (char *) "PacketsToStream",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything | kNodeLayerOppositePrev,
        .layer_group_prev_node = kNodeLayerAnything | kNodeLayerOppositeNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_ping = {
        .name                  = (char *) "ping",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tcp_out = {
        .name                  = (char *) "tcp-out",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tcp = {
        .name                  = (char *) "tcp-in",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_obf1 = {
        .name                  = (char *) "obf1",
        .type                  = (char *) "ObfuscatorClient",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tcp = {
        .name                  = (char *) "tcp-in",
        .type                  = (char *) "TcpListener",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayer4,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_obf2 = {
        .name                  = (char *) "obf2",
        .type                  = (char *) "ObfuscatorServer",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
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

static void testBridgeRelationsSurviveChainCombine(void)
{
    node_t n_tun = {
        .name                  = (char *) "tun-in",
        .type                  = (char *) "TunDevice",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_a = {
        .name                  = (char *) "bridge-a",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_ping = {
        .name                  = (char *) "ping-in",
        .type                  = (char *) "PingClient",
        .flags                 = kNodeFlagChainHead,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayer3,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_br_b = {
        .name                  = (char *) "bridge-b",
        .type                  = (char *) "Bridge",
        .flags                 = kNodeFlagChainHead | kNodeFlagChainEnd,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayerAnything,
        .can_have_next         = true,
        .can_have_prev         = true,
    };

    tunnel_t t_tun  = {.node = &n_tun};
    tunnel_t t_br_a = {.node = &n_br_a};
    tunnel_t t_ping = {.node = &n_ping};
    tunnel_t t_br_b = {.node = &n_br_b};

    bindTunnels(&t_tun, &t_br_a);
    bindTunnels(&t_ping, &t_br_b);

    tunnel_chain_t *dest = tunnelchainCreate(0);
    tunnel_chain_t *src  = tunnelchainCreate(0);

    tunnelchainInsert(dest, &t_tun);
    tunnelchainInsert(dest, &t_br_a);

    tunnelchainInsert(src, &t_ping);
    tunnelchainInsert(src, &t_br_b);

    // Register on src chain before combine
    require(tunnelchainRegisterLayerRelation(
                src, &t_br_a, kTunnelLayerSidePrev, &t_br_b, kTunnelLayerSidePrev, kTunnelLayerRelationSame),
            "failed to register relation on source chain");

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnelchainCombine(dest, src);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);

    require(wwStartupSucceeded(result), "valid chain combination unexpectedly failed startup");
    require(dest->layer_relations_count == 1, "Layer relation was not transferred during combine");

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(dest, &status), "Combined chain solve failed");
    require(dest->resolved_next_layer[0] == kLayerDomainL3, "tun next layer not L3");

    tunnelchainDestroy(dest);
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
        .can_have_next         = true,
        .can_have_prev         = true,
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

static void assignOutOfRangeSlot(tunnel_t *t, uint16_t index, uint32_t *offset)
{
    tunnelDefaultOnIndex(t, index + 1U, offset);
}

static void testInvalidDispatchIndex(void)
{
    // A stateless node can report the correct protocol size and still
    // select storage outside the chain's dispatch slots.
    node_t          node    = makeOptionalTransparentNode("bad-index");
    tunnel_t        t       = {.node = &node, .onIndex = assignOutOfRangeSlot};
    tunnel_t       *nodes[] = {&t};
    tunnel_chain_t *chain   = tunnelchainCreate(1);
    tunnelchainInsert(chain, &t);
    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(chain, &status), "invalid index fixture did not solve");

    node_manager_config_t config  = {.chains = vec_chains_t_init()};
    ww_startup_context_t  startup = {0};
    wwStartupContextBegin(&startup);
    finalizeTunnelChains(&config, nodes, ARRAY_SIZE(nodes));
    require(wwStartupContextEnd(&startup).exit_code == 1 && ! chain->finalized && chain->masterpool_line_pool == NULL,
            "startup published a chain with an out-of-range slot index");
    vec_chains_t_drop(&config.chains);
    tunnelchainDestroy(chain);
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
        .can_have_next         = true,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    return node;
}

static void testFullChainSolvingAndIndexing(bool branched)
{
    testCaseSet(branched ? "256-node merged branch solving and indexing" : "256-node path solving and indexing");
    node_t          nodes[256];
    tunnel_t       *tunnels[256];
    tunnel_chain_t *chain  = tunnelchainCreate(0);
    tunnel_chain_t *branch = branched ? tunnelchainCreate(0) : NULL;
    require(chain != NULL && (! branched || branch != NULL), "failed to create full layer-solving chain");

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    for (uint16_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        nodes[i]                       = makeLoggerTunnelNode("full-chain-node");
        nodes[i].flags                 = kNodeFlagSupportsSplice;
        nodes[i].required_padding_left = 1;
        if (i == 0)
        {
            nodes[i].flags |= kNodeFlagChainHead;
            nodes[i].layer_group           = kNodeLayer4;
            nodes[i].layer_group_prev_node = kNodeLayerNone;
            nodes[i].layer_group_next_node = kNodeLayer4;
            nodes[i].can_have_prev         = false;
        }
        else if (i == 255 || (branched && i == 127))
        {
            nodes[i].flags |= kNodeFlagChainEnd;
            nodes[i].layer_group           = kNodeLayer4;
            nodes[i].layer_group_prev_node = kNodeLayer4;
            nodes[i].layer_group_next_node = kNodeLayerNone;
            nodes[i].can_have_next         = false;
        }
        tunnels[i] = tunnelCreate(&nodes[i], 0, 32);
        require(tunnels[i] != NULL, "failed to create full layer-solving tunnel");
        tunnelchainInsert(branched && i >= 128 ? branch : chain, tunnels[i]);
        if (i != 0)
        {
            if (branched && i == 128)
            {
                tunnelBindDown(tunnels[0], tunnels[i]);
            }
            else
            {
                bindTunnels(tunnels[i - 1], tunnels[i]);
            }
        }
    }
    if (branched)
    {
        require(
            tunnelchainRegisterLayerRelation(
                branch, tunnels[1], kTunnelLayerSidePrev, tunnels[128], kTunnelLayerSidePrev, kTunnelLayerRelationSame),
            "failed to register relation between full-chain branches");
        tunnelchainCombine(chain, branch);
        require(chain->layer_relations_count == 1, "full-chain merge lost its branch relation");
    }
    require(! startupFailurePending() && chain->tunnels.len == 256, "full layer-solving chain was rejected");

    validateTunnelChains(tunnels, ARRAY_SIZE(tunnels));
    require(! startupFailurePending() && chain->layer_solution_ready, "full chain layer validation failed");
    node_manager_config_t cfg = {.chains = vec_chains_t_init()};
    finalizeTunnelChains(&cfg, tunnels, ARRAY_SIZE(tunnels));
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "full chain finalization failed");
    require(chain->finalized && ! chain->contains_packet_node, "full stream chain was not finalized as a stream");
    require(chain->sum_line_state_size == 256 * 32 && chain->sum_padding_left == 256,
            "full chain requirements were truncated");
    for (uint16_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        require(tunnels[i]->chain == chain && tunnels[i]->chain_index == i && tunnels[i]->lstate_offset == i * 32,
                "full chain indexing lost ownership, index, or state offset");
        require(chain->resolved_prev_layer[i] == (i == 0 ? kLayerDomainEmpty : kLayerDomainL4),
                "full chain previous edge resolved to the wrong layer");
        const bool tail = i == 255 || (branched && i == 127);
        require(chain->resolved_next_layer[i] == (tail ? kLayerDomainEmpty : kLayerDomainL4),
                "full chain next edge resolved to the wrong layer");
    }
    vec_chains_t_drop(&cfg.chains);
    tunnelchainDestroy(chain);
    for (uint16_t i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        tunnelDestroy(tunnels[i]);
    }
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_log  = makeLoggerTunnelNode("logger");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "PingServer",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_log  = makeLoggerTunnelNode("logger");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_log  = makeLoggerTunnelNode("logger");
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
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
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = true,
        .can_have_prev         = false,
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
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
        .can_have_next         = false,
        .can_have_prev         = true,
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
    bad_multi_rel.can_have_next         = true;
    bad_multi_rel.layer_group_next_node = kNodeLayerSameAsPrev | kNodeLayerOppositePrev;
    require(! nodeLayerValidateNodeMetadata(&bad_multi_rel, &status), "Multiple relation bits did not fail");

    // 5. Base bits combined with SameAs in layer_group_next_node
    node_t bad_base_same                = base;
    bad_base_same.can_have_next         = true;
    bad_base_same.layer_group_next_node = kNodeLayer3 | kNodeLayerSameAsPrev;
    require(! nodeLayerValidateNodeMetadata(&bad_base_same, &status), "Base plus SameAs did not fail");

    // 6. Wrong-direction relative flag (SameAsNext in next_node)
    node_t bad_dir_next                = base;
    bad_dir_next.can_have_next         = true;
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
    bad_bare_opp.can_have_next         = true;
    bad_bare_opp.layer_group_next_node = kNodeLayerOppositePrev;
    require(! nodeLayerValidateNodeMetadata(&bad_bare_opp, &status), "Bare Opposite without base layer did not fail");

    // 9. can_have_next = false with non-None next_node
    node_t bad_can_next                = base;
    bad_can_next.can_have_next         = false;
    bad_can_next.layer_group_next_node = kNodeLayer4;
    require(! nodeLayerValidateNodeMetadata(&bad_can_next, &status),
            "can_have_next = false with non-None did not fail");

    // 10. can_have_prev = false with non-None prev_node
    node_t bad_can_prev                = base;
    bad_can_prev.can_have_prev         = false;
    bad_can_prev.layer_group_prev_node = kNodeLayer4;
    require(! nodeLayerValidateNodeMetadata(&bad_can_prev, &status),
            "can_have_prev = false with non-None did not fail");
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
    test_packet_lstate_t *ls = lineGetState(l, t);
    ls->magic                = 0xCAFEBABE;
    ls->init_count++;
    tunnelNextUpstreamInit(t, l);
}

static void fakePacketMiddlePayloadU(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    test_packet_lstate_t *ls = lineGetState(l, t);
    require(ls->magic == 0xCAFEBABE, "Payload observed zero/uninitialized line state!");
    ls->payload_count++;
    tunnelNextUpstreamPayload(t, l, buf);
}

static void absorbPacketInit(tunnel_t *t, line_t *l)
{
    (void) t;
    (void) l;
}

static void fakePacketTailPayloadU(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    (void) t;
    (void) l;
    (void) buf;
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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_mid = {
        .name                  = (char *) "test-mid",
        .type                  = (char *) "TestMid",
        .flags                 = kNodeFlagNone,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = kNodeLayerSameAsPrev,
        .layer_group_prev_node = kNodeLayerSameAsNext,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "RawSocket",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer3,
        .can_have_next         = false,
        .can_have_prev         = true,
    };

    // The manager starts at the next node for an ordinary packet head.
    tunnel_t t_head = {.node = &n_head, .fnInitU = absorbPacketInit, .fnPayloadU = tunnelNextUpstreamPayload};
    tunnel_t t_mid  = {
         .node        = &n_mid,
         .lstate_size = tunnelGetCorrectAlignedLineStateSize(sizeof(test_packet_lstate_t)),
         .fnInitU     = fakePacketMiddleInitU,
         .fnPayloadU  = fakePacketMiddlePayloadU,
    };
    tunnel_t t_tail = {.node = &n_tail, .fnInitU = absorbPacketInit, .fnPayloadU = fakePacketTailPayloadU};

    bindTunnels(&t_head, &t_mid);
    bindTunnels(&t_mid, &t_tail);

    tunnel_chain_t *chain = tunnelchainCreate(1);
    tunnelchainInsert(chain, &t_head);
    tunnelchainInsert(chain, &t_mid);
    tunnelchainInsert(chain, &t_tail);

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(chain, &status), "Failed to solve test packet chain");
    require(chain->contains_packet_node, "Packet chain not classified as packet chain");

    uint32_t offset = 0;
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        tunnelDefaultOnIndex(chain->tunnels.tuns[i], i, &offset);
    tunnelchainFinalize(chain);
    require(chain->packet_lines != NULL, "Finalize did not allocate packet lines for packet chain");

    line_t *pkt_line = tunnelchainGetWorkerPacketLine(chain, 0);
    require(pkt_line != NULL, "Worker 0 packet line is NULL");

    // 1. Initial line state before Init is zeroed
    test_packet_lstate_t *ls = lineGetState(pkt_line, &t_mid);
    require(ls->magic == 0, "Line state was non-zero before Init");

    // 2. Run the startup task on the packet line's registered worker.
    const wid_t saved_workers       = GSTATE.workers_count;
    GSTATE.workers_count            = 1;
    test_worker_registry_t registry = {0};
    testWorkerRegistryInstallForDispatch(&registry);
    testWorkerBindWID(0);
    nodemanagerInitializeLineOnTargetWorker(&registry.slots[0], &t_head, pkt_line, NULL);
    require(ls->init_count == 1, "Init callback did not run exactly once");
    require(ls->magic == 0xCAFEBABE, "Init callback did not initialize line state magic");

    // 3. Execute Payload callback on worker packet line
    sbuf_t dummy_buf = {0};
    tunnelUpstreamPayload(&t_head, pkt_line, &dummy_buf);
    require(ls->payload_count == 1, "Payload callback did not run");
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&registry);
    GSTATE.workers_count = saved_workers;

    // 4. Assert topological head is chosen regardless of chain array order
    tunnel_chain_t rev_chain = {0};
    tunnelarrayInsert(&rev_chain.tunnels, &t_tail);
    tunnelarrayInsert(&rev_chain.tunnels, &t_mid);
    tunnelarrayInsert(&rev_chain.tunnels, &t_head);
    t_head.chain = &rev_chain;
    t_mid.chain  = &rev_chain;
    t_tail.chain = &rev_chain;

    require(nodeLayerSolveChain(&rev_chain, &status), "Failed to solve reverse packet chain");
    require(tunnelIsManagerPacketInitHead(&rev_chain, 2), "Topological head was not chosen in reverse array order");
    require(! tunnelIsManagerPacketInitHead(&rev_chain, 0), "Tail was incorrectly chosen as Init head");

    // The chain owns the persistent packet line, but each tunnel still owns and
    // must settle its exact line-state slot before chain teardown.
    memoryZero(ls, t_mid.lstate_size);
    tunnelchainDestroy(chain);
}

/* ========================================================================= */
/* 6. Finding 3: NodeManager Seam & Cleanup Tests                            */
/* ========================================================================= */

static tunnel_t *g_layer_expansion_tunnel;
static uint32_t  g_solved_topology_calls;

static bool insertTransparentTunnelAfterSolvedLayers(tunnel_t *owner, tunnel_chain_t *chain)
{
    g_solved_topology_calls++;
    require(chain->layer_solution_ready, "solved-topology callback ran before the chain was solved");

    if (g_layer_expansion_tunnel->chain == chain)
    {
        return false;
    }

    uint16_t owner_index = 0;
    while (owner_index < chain->tunnels.len && chain->tunnels.tuns[owner_index] != owner)
    {
        owner_index++;
    }
    require(owner_index < chain->tunnels.len, "layer callback owner was absent from its chain");

    tunnel_t *next = owner->next;
    require(next != NULL, "layer callback owner had no next tunnel");

    tunnelchainInsertAt(chain, g_layer_expansion_tunnel, (uint16_t) (owner_index + 1U));
    require(g_layer_expansion_tunnel->chain == chain, "layer-dependent tunnel insertion failed");

    owner->next                    = g_layer_expansion_tunnel;
    g_layer_expansion_tunnel->prev = owner;
    g_layer_expansion_tunnel->next = next;
    next->prev                     = g_layer_expansion_tunnel;
    return true;
}

static void testSolvedTopologyExpansionIsRevalidated(unsigned helper_splice_flags, bool packet_chain)
{
    node_t n_head = {
        .name                  = (char *) "head",
        .type                  = (char *) "TestHead",
        .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
        .layer_group           = packet_chain ? kNodeLayer3 : kNodeLayer4,
        .layer_group_next_node = packet_chain ? kNodeLayer3 : kNodeLayer4Datagram,
        .layer_group_prev_node = kNodeLayerNone,
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_inserted = {
        .name                  = (char *) "inserted",
        .type                  = (char *) (packet_chain ? "Transparent" : "L4Converter"),
        .flags                 = helper_splice_flags,
        .layer_group           = kNodeLayerAnything,
        .layer_group_next_node = packet_chain ? kNodeLayerSameAsPrev : kNodeLayer4Stream,
        .layer_group_prev_node = packet_chain ? kNodeLayerSameAsNext : kNodeLayer4Datagram,
        .can_have_next         = true,
        .can_have_prev         = true,
    };
    node_t n_tail = {
        .name                  = (char *) "tail",
        .type                  = (char *) "TestTail",
        .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
        .layer_group           = packet_chain ? kNodeLayer3 : kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = packet_chain ? kNodeLayer3 : kNodeLayer4Stream,
        .can_have_next         = false,
        .can_have_prev         = true,
    };

    tunnel_t t_head = {
        .node = &n_head, .onIndex = tunnelDefaultOnIndex, .onSolvedTopology = insertTransparentTunnelAfterSolvedLayers};
    tunnel_t t_inserted = {.node = &n_inserted, .onIndex = tunnelDefaultOnIndex};
    tunnel_t t_tail     = {.node = &n_tail, .onIndex = tunnelDefaultOnIndex};
    bindTunnels(&t_head, &t_tail);

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_chain_t *chain       = tunnelchainCreate(packet_chain ? 0 : 1);
    tunnel_chain_t *other_chain = tunnelchainCreate(packet_chain ? 0 : 1);
    require(chain != NULL && other_chain != NULL, "failed to create topology-expansion chains");
    tunnelchainInsert(chain, &t_head);
    tunnelchainInsert(other_chain, &t_tail);
    tunnelchainCombine(chain, other_chain);
    require(! chain->supports_splice, "mutable merged chain advertised splice support before finalization");

    g_layer_expansion_tunnel = &t_inserted;
    g_solved_topology_calls  = 0;
    tunnel_t *t_array[2]     = {&t_head, &t_tail};

    validateTunnelChains(t_array, 2);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);

    require(wwStartupSucceeded(result), "valid layer-dependent topology expansion failed");
    require(g_solved_topology_calls == 2, "solved-topology callback was not rerun against the final solved topology");
    require(chain->tunnels.len == 3 && chain->tunnels.tuns[1] == &t_inserted,
            "layer-dependent tunnel was not inserted in topological order");
    require(chain->layer_solution_ready, "expanded chain did not retain its final layer solution");
    const uint8_t expected_layer = packet_chain ? kLayerDomainL3 : kLayerDomainL4;
    require(chain->resolved_prev_layer[1] == expected_layer && chain->resolved_next_layer[1] == expected_layer,
            "expanded tunnel resolved to the wrong layer");
    require(chain->contains_packet_node == packet_chain, "expanded chain has the wrong packet classification");
    require(! chain->supports_splice, "solved but unfinalized chain advertised splice support");

    node_manager_config_t cfg = {.chains = vec_chains_t_init()};
    wwStartupContextBegin(&startup);
    finalizeTunnelChains(&cfg, t_array, 2);
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "expanded chain failed to finalize");
    require(
        chain->finalized && chain->supports_splice == (WW_HAVE_SPLICE && ! GSTATE.splice_disabled && ! packet_chain &&
                                                       helper_splice_flags == kNodeFlagSupportsSplice),
        "final splice support ignored runtime policy, platform support, packet classification, or the inserted helper");
    require(t_inserted.chain_index == 1, "inserted helper was omitted from final indexing");
    if (! packet_chain)
    {
        require(tunnelchainGetWorkerPacketLine(chain, 0) == NULL, "normal datagrams created a worker packet line");
    }
    vec_chains_t_drop(&cfg.chains);
    tunnelchainDestroy(chain);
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
        require(nodes[i].flags == kNodeFlagSupportsSplice, "router lost splice capability");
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
        tunnel_t *entry = pipetunnelCreate(child);
        require(entry != NULL, "construct ReverseServer pipe wrapper");
        tunnel_t        bridge  = {.node = &bridge_node};
        node_t          blocker = {.type = (char *) "blocker", .flags = kNodeFlagBlocksSplice};
        tunnel_t        tail    = {.node = &blocker};
        tunnel_chain_t *chain   = tunnelchainCreate(0);
        require(chain != NULL, "construct ReverseServer capability chain");
        entry->onChain(entry, chain);
        bindTunnels(child, &bridge);
        tunnelchainInsert(chain, &bridge);
        require(chain->tunnels.len == 3 && entry->node == child->node, "pipe wrapper lost child metadata");
        if (blocked)
        {
            bindTunnels(&bridge, &tail);
            tunnelchainInsert(chain, &tail);
        }
        tunnelchainFinalize(chain);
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
            tunnel_t *child    = tunnelCreate(&nodes[i], 0, 0);
            tunnel_t *entry    = i == 1 ? pipetunnelCreate(child) : child;
            node_t    neighbor = {.type  = (char *) "neighbor",
                                  .flags = blocked ? kNodeFlagBlocksSplice : kNodeFlagSupportsSplice};
            tunnel_t *next     = tunnelCreate(&neighbor, 0, 0);
            tunnelBind(child, next);
            tunnel_chain_t *chain = tunnelchainCreate(0);
            entry->onChain(entry, chain);
            tunnelchainInsert(chain, next);
            require(chain->tunnels.len == (i == 1 ? 3 : 2), "server wrapper missing from expanded chain");
            tunnelchainFinalize(chain);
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
        require(node->can_have_prev && node->can_have_next == (i != 3) && node->is_adapter == (i == 3),
                "easy node placement constraints changed");
        for (unsigned packet = 0; packet <= (unsigned) dual; ++packet)
        {
            node_t   head = {.type                  = (char *) "source",
                             .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                             .layer_group           = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_next_node = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_prev_node = kNodeLayerNone,
                             .can_have_next         = true};
            node_t   tail = {.type                  = (char *) "sink",
                             .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
                             .layer_group           = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_prev_node = packet ? kNodeLayer3 : kNodeLayer4,
                             .layer_group_next_node = kNodeLayerNone,
                             .can_have_prev         = true};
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
        require(nodes[i].required_padding_left == 0 && nodes[i].can_have_next == head && nodes[i].can_have_prev != head,
                "UDP capability changed padding or placement");
        require(nodes[i].layer_group == (i == 0 ? kNodeLayerAnything : kNodeLayer4), "UDP capability changed layer");
    }
    cJSON *settings = cJSON_Parse("{\"enabled\":true}");
    require(settings != NULL, "failed to create child settings fixture");
    node_t *combined_listener    = &nodes[2];
    node_t *combined_connector   = &nodes[3];
    combined_listener->name      = combined_listener->type;
    combined_listener->hash_name = combined_listener->hash_type;
    node_t children[4];
    require(nodeConfigureChild(
                &children[0], nodeTcpListenerGet(), combined_listener, ".tcp", kNodeChildLinkOwnerSelf, settings) &&
                nodeConfigureChild(
                    &children[1], nodeUdpListenerGet(), combined_listener, ".udp", kNodeChildLinkOwnerSelf, NULL) &&
                nodeConfigureChild(
                    &children[2], nodeTcpConnectorGet(), combined_connector, ".tcp", kNodeChildLinkNone, NULL) &&
                nodeConfigureChild(
                    &children[3], nodeUdpConnectorGet(), combined_connector, ".udp", kNodeChildLinkNone, NULL),
            "combined wrapper child configuration");
    require(children[0].next != NULL && children[0].node_settings_json == settings,
            "child configuration did not set a private link and borrow settings");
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
        nodeClearChild(&children[i]);
        require(children[i].name == NULL && children[i].next == NULL && children[i].type == NULL &&
                    children[i].hash_name == 0 && children[i].hash_next == 0 && children[i].node_settings_json == NULL,
                "child cleanup did not clear owned identity and borrowed settings references");
    }
    require(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(settings, "enabled")),
            "child cleanup changed borrowed settings");
    cJSON_Delete(settings);

    node_t partial = {.type = stringDuplicate("partial")};
    nodeClearChild(&partial);
    require(partial.type == NULL, "partial child cleanup did not clear its type");
    nodeClearChild(&partial);

    for (unsigned i = 0; i < ARRAY_SIZE(nodes); ++i)
        memoryFree(nodes[i].type);
}
#endif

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
        .can_have_next         = true,
        .can_have_prev         = false,
    };
    node_t n_tail = {
        .name                  = (char *) "tail-l4",
        .type                  = (char *) "TcpConnector",
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer4,
        .layer_group_next_node = kNodeLayerNone,
        .layer_group_prev_node = kNodeLayer4,
        .can_have_next         = false,
        .can_have_prev         = true,
    };

    tunnel_t t_head = {.node = &n_head};
    tunnel_t t_tail = {.node = &n_tail};
    bindTunnels(&t_head, &t_tail);

    tunnel_t *t_array[2] = {&t_head, &t_tail};

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &t_head);
    tunnelarrayInsert(&chain.tunnels, &t_tail);
    t_head.chain = &chain;
    t_tail.chain = &chain;

    validateTunnelChains(t_array, 2);

    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    require(result.exit_code == 1, "Validation failure was not recorded in startup context");
    require(! chain.layer_solution_ready, "Failed chain has layer_solution_ready = true");
}

int main(void)
{
    testCaseSet("node_layer_validation_test");
    testValidL4Chain();
    testConfiguredL4Links();
    testInputHintMetadata();
    testValidTransparentMiddleChainL4();
    testValidTransparentMiddleChainL3();
    testValidMultiHopTransparent();
    testFullChainSolvingAndIndexing(false);
    testFullChainSolvingAndIndexing(true);
    testInvalidDispatchIndex();
    testValidOppositeLayerChainL3toL4();
    testValidOppositeLayerChainL4toL3();
    testValidBridgeSameLayerL3();
    testValidBridgeSameLayerL4();
    testRejectBridgeMixedLayerL3L4();
    testRejectBridgeMixedLayerAcrossTransparent();
    testBridgeRelationsSurviveChainCombine();
    testValidLoggerTunnelL3toL3();
    testValidLoggerTunnelL4toL4();
    testRejectLoggerTunnelL3toL4();
    testValidConditionalSameAsStandalone();
    testValidConditionalSameAsHead();
    testValidConditionalSameAsTail();
    testRejectMiddleNodesAtBoundaries();
    testRejectOppositeMissingSide();
    testMalformedMetadataMatrix();
    testPacketLineInitAndPayloadExecution();
    const bool saved_splice_disabled = GSTATE.splice_disabled;
    for (unsigned int disabled = 0; disabled < 2; ++disabled)
    {
        GSTATE.splice_disabled = disabled != 0;
        testSolvedTopologyExpansionIsRevalidated(kNodeFlagNone, false);
        testSolvedTopologyExpansionIsRevalidated(kNodeFlagSupportsSplice, false);
        testSolvedTopologyExpansionIsRevalidated(kNodeFlagBlocksSplice, false);
        testSolvedTopologyExpansionIsRevalidated(kNodeFlagSupportsSplice | kNodeFlagBlocksSplice, false);
        testSolvedTopologyExpansionIsRevalidated(kNodeFlagNone, true);
        testSolvedTopologyExpansionIsRevalidated(kNodeFlagSupportsSplice, true);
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
    testNodeManagerPreFinalizationChainCleanup();

    printf("ALL node_layer_validation unit tests passed successfully!\n");
    return 0;
}
