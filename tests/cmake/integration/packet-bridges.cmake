# StreamToPackets chooses a return carrier per inner flow by rendezvous hashing,
# so adding or removing a stream line remaps some flows to a different carrier and
# a packet may overtake one already in flight on the old carrier. That is a
# documented property of the node, and the tester pair is a strictly ordered
# integrity checker, so every bridge case has to keep one of the two out of play:
#
#   - the three multi-chunk cases below run on one worker (workers.txt), which
#     gives them one stream line and no membership change to reorder around;
#   - the multi-worker case keeps four workers for the affinity contract and uses
#     chunk-count 1, so each worker exchanges a single packet and has no ordering
#     of its own to violate.
#
# Cross-worker ownership and per-flow selection are covered precisely and
# deterministically by streamtopackets_ownership_test and
# packetstostream_bridge_affinity_test.
add_waterwall_integration_test(waterwall.packets_stream_bridge_roundtrip packets_stream_bridge_roundtrip)
add_waterwall_integration_test(waterwall.packets_stream_bridge_hard_validation_roundtrip packets_stream_bridge_hard_validation_roundtrip)
add_waterwall_integration_test(waterwall.packets_stream_bridge_hard_validation_udp_roundtrip packets_stream_bridge_hard_validation_udp_roundtrip)
add_waterwall_integration_test(waterwall.packets_stream_bridge_tcp_multiworker_roundtrip packets_stream_bridge_tcp_multiworker_roundtrip)
add_waterwall_integration_test(waterwall.udp_listener_packet_bridge_roundtrip udp_listener_packet_bridge_roundtrip)
add_waterwall_integration_test(waterwall.udp_connector_packet_balance_mode_roundtrip udp_connector_packet_balance_mode_roundtrip)
add_waterwall_integration_test(waterwall.connection_to_packets_tcp_bridge_roundtrip connection_to_packets_tcp_bridge_roundtrip)
add_waterwall_integration_test(waterwall.connection_to_packets_tcp_bridge_multiworker_roundtrip connection_to_packets_tcp_bridge_multiworker_roundtrip)
add_waterwall_integration_test(waterwall.connection_to_packets_udp_bridge_roundtrip connection_to_packets_udp_bridge_roundtrip)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET ConnectionToPackets AND TARGET PacketsToConnection AND TARGET TcpListener AND
   TARGET TcpConnector AND TARGET Router AND TARGET BlackHole)
  add_waterwall_slow_reader_probe(connection_to_packets)
endif()
if(TARGET FakeTcpHeaderClient AND TARGET FakeTcpHeaderServer AND TARGET IpOverrider)
  if(TARGET EncryptionClient AND TARGET EncryptionServer AND TARGET TesterClient AND TARGET TesterServer)
    add_waterwall_integration_test(waterwall.fake_tcp_header_encrypted_packet_roundtrip fake_tcp_header_encrypted_packet_roundtrip)
  endif()
  add_waterwall_integration_test(waterwall.fake_tcp_header_udp_roundtrip fake_tcp_header_udp_roundtrip)
  if(TARGET ConnectionToPackets AND TARGET PacketsToConnection AND TARGET TcpListener AND TARGET TcpConnector)
    add_waterwall_integration_test(waterwall.fake_tcp_header_tcp_roundtrip fake_tcp_header_tcp_roundtrip)
  endif()
endif()
# Unsupported fragments are bounded drops; both input directions and cleanup
# are covered by the local_stack_fragment_input native fixtures.
add_waterwall_integration_test(waterwall.ping_server_packets_to_connection_alignment_roundtrip ping_server_packets_to_connection_alignment_roundtrip)

add_waterwall_expected_failure_integration_test(
  waterwall.node_layer_tundevice_tcpconnector_conflict
  node_layer_tundevice_tcpconnector_conflict
  "requires same layer on both sides, but sides resolved to incompatible domains"
)
add_waterwall_expected_failure_integration_test(
  waterwall.node_layer_bridge_l3_l4_conflict
  node_layer_bridge_l3_l4_conflict
  "registered layer relation between node"
)
add_waterwall_expected_failure_integration_test(
  waterwall.bridge_self_pair_rejected
  bridge_self_pair_rejected
  "Bridge: pair node \"bridge-a\" must name a distinct Bridge node"
)
add_waterwall_expected_failure_integration_test(
  waterwall.bridge_nonbridge_pair_rejected
  bridge_nonbridge_pair_rejected
  "Bridge: pair node \"dropper\" must name a distinct Bridge node"
)
add_waterwall_expected_failure_integration_test(
  waterwall.bridge_nonreciprocal_pair_rejected
  bridge_nonreciprocal_pair_rejected
  "Bridge: pair configuration for node \"bridge-a\" is not reciprocal"
)
add_waterwall_expected_failure_integration_test(
  waterwall.udpstatelesssocket_removed
  udpstatelesssocket_removed
  "node creation failure: library \"UdpStatelessSocket\""
)

add_waterwall_integration_test(waterwall.udp_over_tcp_roundtrip udp_over_tcp_roundtrip)
add_waterwall_integration_test(waterwall.tcpudp_listener_connector_tcp_sandwich_roundtrip tcpudp_listener_connector_tcp_sandwich_roundtrip)
add_waterwall_integration_test(waterwall.tcpudp_listener_connector_udp_sandwich_roundtrip tcpudp_listener_connector_udp_sandwich_roundtrip)
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND TARGET TcpUdpListener AND TARGET TcpUdpConnector)
  add_waterwall_probe_integration_test(waterwall.tcpudp_shared_port_probe tcpudp_shared_port_probe 15)
endif()
if(INCLUDE_TESTER_CLIENT AND INCLUDE_TESTER_SERVER AND INCLUDE_TCP_LISTENER AND INCLUDE_UDP_LISTENER
   AND INCLUDE_TCPCONNECTOR AND INCLUDE_UDP_CONNECTOR AND INCLUDE_TCP_UDP_LISTENER AND INCLUDE_TCP_UDP_CONNECTOR
   AND INCLUDE_UDP_OVER_TCP_CLIENT AND INCLUDE_UDP_OVER_TCP_SERVER AND INCLUDE_ROUTER AND INCLUDE_BLACKHOLE)
  if(INCLUDE_HEADER_CLIENT AND INCLUDE_HEADER_SERVER)
    add_waterwall_integration_test(waterwall.tcpudp_udp_over_tcp_udp_roundtrip tcpudp_udp_over_tcp_udp_roundtrip)
  endif()
  add_waterwall_integration_test(waterwall.tcpudp_udp_over_tcp_large_udp_roundtrip tcpudp_udp_over_tcp_large_udp_roundtrip)
endif()

if(LINUX AND NOT CMAKE_CROSSCOMPILING AND TARGET UdpOverTcpClient AND TARGET UdpOverTcpServer
   AND TARGET UdpListener AND TARGET UdpConnector AND TARGET TcpListener AND TARGET TcpConnector)
  foreach(splice_mode IN ITEMS true false)
    add_waterwall_isolated_test(waterwall.udpovertcp_udp_splice_${splice_mode}
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/udp_over_tcp_splice_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}")
    set_tests_properties(waterwall.udpovertcp_udp_splice_${splice_mode} PROPERTIES TIMEOUT 60)
    add_waterwall_test_labels(waterwall.udpovertcp_udp_splice_${splice_mode} "integration" "tunnels" "splice" "udp")
    add_waterwall_case_resource_lock(waterwall.udpovertcp_udp_splice_${splice_mode} udpovertcp_udp_splice)
  endforeach()
endif()
add_waterwall_packet_analysis_test(waterwall.udp_connector_listener_packet_loss_multiworker udp_connector_listener_packet_loss_multiworker)
add_waterwall_packet_analysis_test(waterwall.udp_listener_connector_packet_loss_multiworker udp_listener_connector_packet_loss_multiworker)
add_waterwall_packet_analysis_test(waterwall.udp_listener_multiport_socket_packet_loss_multiworker udp_listener_multiport_socket_packet_loss_multiworker)
add_waterwall_integration_test(waterwall.udp_connector_listener_connection_multiworker_roundtrip udp_connector_listener_connection_multiworker_roundtrip)
add_waterwall_integration_test(waterwall.udp_listener_connector_connection_multiworker_roundtrip udp_listener_connector_connection_multiworker_roundtrip)
add_waterwall_integration_test(waterwall.udp_listener_multiport_socket_connection_multiworker_roundtrip udp_listener_multiport_socket_connection_multiworker_roundtrip)
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_UDP_LISTENER AND INCLUDE_UDP_CONNECTOR)
  add_waterwall_probe_integration_test(waterwall.udp_listener_wildcard_reply_source udp_listener_wildcard_reply_source 15)
  if(INCLUDE_ROUTER)
    add_waterwall_isolated_test(waterwall.udp_listener_mapped_destination_rule
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" udp-destination-rule)
    set_tests_properties(waterwall.udp_listener_mapped_destination_rule PROPERTIES TIMEOUT 30)
    add_waterwall_test_labels(waterwall.udp_listener_mapped_destination_rule "integration" "tunnels" "routing")
  endif()
endif()

add_waterwall_packet_analysis_test(waterwall.packet_analysis_ping_roundtrip packet_analysis_ping_roundtrip)
add_waterwall_packet_analysis_test(waterwall.packet_analysis_ping6_roundtrip packet_analysis_ping6_roundtrip)
add_waterwall_packet_analysis_test(waterwall.packet_analysis_ping6_ipv6_in_ipv4_roundtrip packet_analysis_ping6_ipv6_in_ipv4_roundtrip)
if(TARGET PacketGenerator AND TARGET PacketCounter)
  add_waterwall_packet_analysis_test(waterwall.packet_analysis_ping_variants packet_analysis_ping_variants)
endif()
if(TARGET PacketGenerator AND TARGET PingClient AND TARGET PingServer AND TARGET Ping6Client AND TARGET Ping6Server
   AND TARGET PacketCounter)
  add_waterwall_packet_analysis_test(waterwall.packet_analysis_ping_pairs packet_analysis_ping_pairs)
endif()
add_waterwall_packet_analysis_test(waterwall.packet_analysis_disturber_loss packet_analysis_disturber_loss)
if(TARGET PacketSplitStream AND TARGET PacketGenerator AND TARGET PacketCounter AND TARGET BlackHole)
  add_waterwall_packet_analysis_test(waterwall.packet_analysis_split_stream packet_analysis_split_stream)
endif()
if(TARGET PacketDuplicator AND TARGET PacketGenerator AND TARGET PacketCounter AND TARGET IpOverrider AND TARGET Bridge)
  add_waterwall_packet_analysis_test(waterwall.packet_analysis_duplicator packet_analysis_duplicator)
endif()
add_waterwall_packet_analysis_test(waterwall.packet_analysis_receiver_head_bridge packet_analysis_receiver_head_bridge)
add_waterwall_packet_analysis_test(waterwall.packet_analysis_all_protocols packet_analysis_all_protocols)
add_waterwall_packet_analysis_test(waterwall.packet_analysis_unexpected_protocol packet_analysis_unexpected_protocol)

add_waterwall_integration_test(
  waterwall.ipmanipulator_tcp_custom_protocol_roundtrip
  ipmanipulator_tcp_custom_protocol_roundtrip
)
add_waterwall_integration_test(
  waterwall.ipmanipulator_udp_custom_protocol_roundtrip
  ipmanipulator_udp_custom_protocol_roundtrip
)
add_waterwall_integration_test(
  waterwall.ipmanipulator_tcp_custom_protocol_transport_roundtrip
  ipmanipulator_tcp_custom_protocol_transport_roundtrip
)
add_waterwall_integration_test(
  waterwall.ipmanipulator_tcp_custom_protocol_transport_bridge_roundtrip
  ipmanipulator_tcp_custom_protocol_transport_bridge_roundtrip
)
