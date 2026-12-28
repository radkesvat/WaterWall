# Explicit integration registrations; preserve namespace and family variants.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_SOCKS_5_SERVER
   AND INCLUDE_TCP_UDP_LISTENER AND INCLUDE_UDP_CONNECTOR AND INCLUDE_ROUTER AND INCLUDE_BLACKHOLE)
  add_waterwall_isolated_test(waterwall.l4_payload_socks_udp_ingress
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" socks-udp-ingress)
  set_tests_properties(waterwall.l4_payload_socks_udp_ingress PROPERTIES TIMEOUT 90)
  add_waterwall_test_labels(waterwall.l4_payload_socks_udp_ingress "integration" "tunnels" "configuration" "socks")
endif()
add_waterwall_integration_test(waterwall.socks5_noauth_tcp_loopback socks5_noauth_tcp_loopback)
if(TARGET Socks5Client AND TARGET Socks5Server AND
   TARGET TcpListener AND TARGET TcpConnector AND TARGET TesterClient AND TARGET TesterServer)
  if(TARGET TrojanClient AND TARGET TrojanServer)
    add_waterwall_integration_test(waterwall.socks5_local_trojan_tcp_loopback socks5_local_trojan_tcp_loopback)
  endif()
  foreach(protocol IN ITEMS Vless Vmess)
    if(TARGET ${protocol}Client AND TARGET ${protocol}Server)
      string(TOLOWER "${protocol}" protocol_lower)
      set(local_case "waterwall.socks5_local_${protocol_lower}_tcp_loopback")
      add_waterwall_isolated_test(${local_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/socks5_local_stream_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${protocol}")
      set_tests_properties(${local_case} PROPERTIES TIMEOUT 120)
      add_waterwall_test_labels(${local_case} "integration" "tunnels" "socks")
      add_waterwall_case_resource_lock(${local_case} socks5_local_trojan_tcp_loopback)
    endif()
  endforeach()
endif()
add_waterwall_probe_integration_test(waterwall.socks5_connect_large_body_probe socks5_connect_large_body_probe 30)
add_waterwall_probe_integration_test(waterwall.socks5_client_large_reply_probe socks5_client_large_reply_probe 30)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET Socks5Client AND TARGET Socks5Server AND TARGET AuthenticationClient AND TARGET AuthenticationServer)
  foreach(side IN ITEMS client server)
    foreach(auth_mode IN ITEMS noauth auth)
      foreach(splice_mode IN ITEMS true false)
        set(socks_splice_case waterwall.socks5${side}_tcp_${auth_mode}_splice_${splice_mode})
        add_waterwall_isolated_test(${socks_splice_case}
          "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/socks5_splice_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${side}" "${splice_mode}" "${auth_mode}")
        set_tests_properties(${socks_splice_case} PROPERTIES TIMEOUT 60)
        add_waterwall_test_labels(${socks_splice_case} "integration" "tunnels" "socks" "splice")
        add_waterwall_case_resource_lock(${socks_splice_case} socks5_splice)
      endforeach()
    endforeach()
  endforeach()
  if(TARGET TcpUdpConnector AND TARGET TcpUdpListener AND TARGET UdpListener AND TARGET UdpConnector)
    foreach(side IN ITEMS client server)
      set(socks_udp_case waterwall.socks5${side}_udp_ordinary_reads)
      add_waterwall_isolated_test(${socks_udp_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/socks5_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "udp_${side}" true noauth)
      set_tests_properties(${socks_udp_case} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(${socks_udp_case} "integration" "tunnels" "socks" "udp" "splice")
      add_waterwall_case_resource_lock(${socks_udp_case} socks5_splice)
    endforeach()
    foreach(splice_mode IN ITEMS true false)
      set(socks_udp_case waterwall.socks5server_udp_auth_bandwidth_splice_${splice_mode})
      add_waterwall_isolated_test(${socks_udp_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/socks5_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" udp_server "${splice_mode}" auth_bandwidth)
      set_tests_properties(${socks_udp_case} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(${socks_udp_case} "integration" "tunnels" "socks" "udp" "splice")
      add_waterwall_case_resource_lock(${socks_udp_case} socks5_splice)
    endforeach()
  endif()
endif()
add_waterwall_expected_failure_integration_test(
  waterwall.socks5_udp_requires_dynamic_provider
  socks5_udp_requires_dynamic_provider
  "Socks5Server: could not resolve dynamic UDP provider"
)
add_waterwall_probe_integration_test(
  waterwall.socks5_udp_dynamic_endpoint_isolation_probe
  socks5_udp_dynamic_endpoint_isolation_probe
  30
)
add_waterwall_probe_integration_test(
  waterwall.socks5_udp_outbound_isolation_probe
  socks5_udp_outbound_isolation_probe
  30
)
add_waterwall_probe_integration_test(
  waterwall.socks5_udp_packet_balancing_probe
  socks5_udp_packet_balancing_probe
  30
)
add_waterwall_probe_integration_test(
  waterwall.socks5_udp_late_reply_probe
  socks5_udp_late_reply_probe
  30
)
add_waterwall_integration_test(waterwall.socks5_noauth_udp_loopback socks5_noauth_udp_loopback)
add_waterwall_integration_test(waterwall.socks5_noauth_udp_encryption_loopback socks5_noauth_udp_encryption_loopback)
add_waterwall_integration_test(waterwall.socks5_noauth_udp_packet_balanced_connector_loopback socks5_noauth_udp_packet_balanced_connector_loopback)
add_waterwall_integration_test(waterwall.socks5_noauth_udp_router_connector_loopback socks5_noauth_udp_router_connector_loopback)
add_waterwall_integration_test(waterwall.socks5_noauth_dest_protocol_tcp_loopback socks5_noauth_dest_protocol_tcp_loopback)
add_waterwall_integration_test(waterwall.socks5_dest_context_domain_resolve_udp_loopback socks5_dest_context_domain_resolve_udp_loopback)
add_waterwall_integration_test(waterwall.socks5_noauth_dest_protocol_udp_loopback socks5_noauth_dest_protocol_udp_loopback)
add_waterwall_integration_test(waterwall.socks5_noauth_dest_protocol_fallback_tcp_loopback socks5_noauth_dest_protocol_fallback_tcp_loopback)
