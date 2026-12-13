add_waterwall_integration_test(waterwall.sniffrouter_non_http_tcp_loopback sniffrouter_non_http_tcp_loopback)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND TARGET Router AND TARGET SniffRouter)
  foreach(router_mode IN ITEMS router_metadata router_sniff router_resolve sniffrouter)
    foreach(splice_mode IN ITEMS true false)
      set(router_case waterwall.${router_mode}_tcp_splice_${splice_mode})
      add_waterwall_isolated_test(${router_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/router_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${router_mode}" "${splice_mode}")
      set_tests_properties(${router_case} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(${router_case} "integration" "tunnels")
      add_waterwall_case_resource_lock(${router_case} router_splice)
    endforeach()
  endforeach()
endif()
add_waterwall_integration_test(waterwall.sniffrouter_http_domain_tcp_loopback sniffrouter_http_domain_tcp_loopback)
add_waterwall_probe_integration_test(
  waterwall.sniffrouter_tls_sni_camouflage_probe
  sniffrouter_tls_sni_camouflage_probe
  30
)
add_waterwall_integration_test(waterwall.router_connector_rule_target_tcp_loopback router_connector_rule_target_tcp_loopback)
add_waterwall_integration_test(waterwall.router_domainresolver_connector_rule_target_tcp_loopback router_domainresolver_connector_rule_target_tcp_loopback)
if(TARGET TesterClient AND TARGET TesterServer AND TARGET Router)
  add_waterwall_integration_test_with_timeout(
    waterwall.tester_client_router_sniffing_direct tester_client_router_sniffing_direct 10)
endif()

if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TCP_LISTENER AND INCLUDE_HEADER_SERVER
   AND INCLUDE_KEEPALIVE_SERVER AND INCLUDE_TCPCONNECTOR)
  add_waterwall_isolated_test(waterwall.live_transport_refusal_log
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" runtime-refusal-log)
  set_tests_properties(waterwall.live_transport_refusal_log PROPERTIES TIMEOUT 30)
  add_waterwall_test_labels(waterwall.live_transport_refusal_log "integration" "tunnels" "routing")
endif()
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TCP_LISTENER AND INCLUDE_HEADER_SERVER
   AND INCLUDE_TCP_UDP_CONNECTOR)
  add_waterwall_isolated_test(waterwall.l4_payload_header_direct_connector
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" header-direct)
  set_tests_properties(waterwall.l4_payload_header_direct_connector PROPERTIES TIMEOUT 30)
  add_waterwall_test_labels(waterwall.l4_payload_header_direct_connector "integration" "tunnels" "routing")
endif()
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TCP_LISTENER AND INCLUDE_HEADER_SERVER
   AND INCLUDE_UDP_OVER_TCP_SERVER AND INCLUDE_UDP_CONNECTOR)
  add_waterwall_isolated_test(waterwall.l4_payload_header_stream
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" header-stream)
  set_tests_properties(waterwall.l4_payload_header_stream PROPERTIES TIMEOUT 30)
  add_waterwall_test_labels(waterwall.l4_payload_header_stream "integration" "tunnels" "framing")
endif()
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TESTER_CLIENT AND INCLUDE_PACKETS_TO_STREAM AND INCLUDE_LOGGER_TUNNEL
   AND INCLUDE_TCP_LISTENER AND INCLUDE_UDP_LISTENER AND INCLUDE_TCPCONNECTOR AND INCLUDE_UDP_CONNECTOR
   AND INCLUDE_TCP_UDP_CONNECTOR)
  add_waterwall_isolated_test(waterwall.l4_payload_dispatch_topology
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" dispatch)
  set_tests_properties(waterwall.l4_payload_dispatch_topology PROPERTIES TIMEOUT 30)
  add_waterwall_test_labels(waterwall.l4_payload_dispatch_topology "integration" "tunnels" "configuration" "routing")
endif()
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TCP_UDP_LISTENER AND INCLUDE_TCP_UDP_CONNECTOR AND INCLUDE_ROUTER
   AND INCLUDE_TCPCONNECTOR AND INCLUDE_UDP_CONNECTOR AND INCLUDE_TESTER_CLIENT AND INCLUDE_PACKETS_TO_STREAM)
  add_waterwall_isolated_test(waterwall.l4_payload_routing_topology
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" routing)
  set_tests_properties(waterwall.l4_payload_routing_topology PROPERTIES TIMEOUT 90)
  add_waterwall_test_labels(waterwall.l4_payload_routing_topology "integration" "tunnels" "configuration" "routing")
endif()

if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TCP_LISTENER AND INCLUDE_TCPCONNECTOR AND INCLUDE_UDP_CONNECTOR
   AND INCLUDE_ROUTER AND INCLUDE_HTTP_PROXY_SERVER)
  add_waterwall_isolated_test(waterwall.l4_payload_routing_context
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" routing-context)
  set_tests_properties(waterwall.l4_payload_routing_context PROPERTIES TIMEOUT 90)
  add_waterwall_test_labels(waterwall.l4_payload_routing_context "integration" "tunnels" "configuration" "routing")
endif()
