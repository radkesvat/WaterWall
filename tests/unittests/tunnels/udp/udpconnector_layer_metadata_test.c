/*
 * Covers: udpconnector layer metadata; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testDirectPacketGeneratorPlacementIsRejected, testPacketsToStreamPlacementIsAccepted,
 * testCarrierInputRequirements CTest: waterwall.udpconnector_layer_metadata_unit
 */
/*
 * Regression coverage for UdpConnector's public layer metadata.
 *
 * The test uses the real node descriptors so it fails if UdpConnector is made
 * packet-compatible again or if PacketsToStream stops providing the explicit
 * Layer-3 to Layer-4 boundary.
 */

#include "PacketGenerator/interface.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "PacketsToStream/interface.h"
#include "UdpConnector/interface.h"

#include "net/node_layer_solver.h"


static void bindTunnels(tunnel_t *from, tunnel_t *to)
{
    from->next = to;
    to->prev   = from;
}

static void releaseNodeTypes(node_t *sender, node_t *bridge, node_t *connector)
{
    memoryFree(sender->type);
    if (bridge != NULL)
    {
        memoryFree(bridge->type);
    }
    memoryFree(connector->type);
}

static void testDirectPacketGeneratorPlacementIsRejected(void)
{
    node_t sender    = nodePacketGeneratorGet();
    node_t connector = nodeUdpConnectorGet();

    sender.name    = (char *) "packet-generator";
    connector.name = (char *) "udp-connector";

    require(connector.layer_group == kNodeLayer4, "UdpConnector does not advertise Layer 4");
    require(connector.layer_group_prev_node == kNodeLayer4Datagram,
            "UdpConnector does not require a datagram previous node");
    require(connector.layer_group_next_node == kNodeLayerNone, "UdpConnector unexpectedly permits a following node");

    tunnel_t sender_tunnel    = {.node = &sender};
    tunnel_t connector_tunnel = {.node = &connector};
    bindTunnels(&sender_tunnel, &connector_tunnel);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &sender_tunnel);
    tunnelarrayInsert(&chain.tunnels, &connector_tunnel);

    node_layer_solver_status_t status = {0};
    require(! nodeLayerSolveChain(&chain, &status),
            "PacketGenerator -> UdpConnector unexpectedly solved without a packet/stream bridge");
    require(status.code == kNodeLayerSolverErrConflict,
            "direct PacketGenerator -> UdpConnector failed for an unexpected reason");

    releaseNodeTypes(&sender, NULL, &connector);
}

static void testPacketsToStreamPlacementIsAccepted(void)
{
    node_t sender    = nodePacketGeneratorGet();
    node_t bridge    = nodePacketsToStreamGet();
    node_t connector = nodeUdpConnectorGet();

    sender.name    = (char *) "packet-generator";
    bridge.name    = (char *) "packets-to-stream";
    connector.name = (char *) "udp-connector";

    tunnel_t sender_tunnel    = {.node = &sender};
    tunnel_t bridge_tunnel    = {.node = &bridge};
    tunnel_t connector_tunnel = {.node = &connector};
    bindTunnels(&sender_tunnel, &bridge_tunnel);
    bindTunnels(&bridge_tunnel, &connector_tunnel);

    tunnel_chain_t chain = {0};
    tunnelarrayInsert(&chain.tunnels, &sender_tunnel);
    tunnelarrayInsert(&chain.tunnels, &bridge_tunnel);
    tunnelarrayInsert(&chain.tunnels, &connector_tunnel);

    node_layer_solver_status_t status = {0};
    require(nodeLayerSolveChain(&chain, &status), "PacketGenerator -> PacketsToStream -> UdpConnector was rejected");
    require(chain.contains_packet_node, "bridged chain was not classified as containing a packet side");
    require(chain.resolved_next_layer[0] == kLayerDomainL3, "PacketGenerator output did not resolve to Layer 3");
    require(chain.resolved_prev_layer[1] == kLayerDomainL3, "PacketsToStream input did not resolve to Layer 3");
    require(chain.resolved_next_layer[1] == kLayerDomainL4, "PacketsToStream output did not resolve to Layer 4");
    require(chain.resolved_prev_layer[2] == kLayerDomainL4, "UdpConnector input did not resolve to Layer 4");

    releaseNodeTypes(&sender, &bridge, &connector);
}

static void testCarrierInputRequirements(void)
{
    const char *settings[] = {"{}", "{\"protocol\":\"tcp\"}", "{\"protocol\":\"udp\"}"};
    for (size_t i = 0; i < ARRAY_SIZE(settings); ++i)
    {
        node_t bridge             = nodePacketsToStreamGet();
        bridge.node_settings_json = cJSON_Parse(settings[i]);
        require(bridge.node_settings_json, "could not prepare carrier protocol settings");
        tunnel_t *reader = bridge.createHandle(&bridge);
        require(reader && reader->separate_input_lines && ! reader->required_input_upstream &&
                    reader->required_input_downstream == (i == 2 ? 0U : kMaxAllowedPacketLength),
                "PacketsToStream must declare one IPv4 frame only on a TCP-capable carrier");
        reader->onDestroy(reader, wwLifecycleStartupRollback());
        cJSON_Delete(bridge.node_settings_json);
        memoryFree(bridge.type);
    }
}

int main(void)
{
    testCaseSet("udpconnector_layer_metadata_test");
    testDirectPacketGeneratorPlacementIsRejected();
    testPacketsToStreamPlacementIsAccepted();
    testCarrierInputRequirements();

    printf("UDP CONNECTOR LAYER METADATA TESTS PASSED\n");
    return 0;
}
