# Explicit integration registrations; preserve namespace and family variants.
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TROJAN_SERVER AND INCLUDE_ENCRYPTION_CLIENT AND INCLUDE_ENCRYPTION_SERVER
   AND INCLUDE_TCP_UDP_CONNECTOR AND INCLUDE_TESTER_CLIENT AND INCLUDE_PACKETS_TO_STREAM AND INCLUDE_UDP_CONNECTOR
   AND INCLUDE_TCP_LISTENER)
  add_waterwall_isolated_test(waterwall.l4_payload_mixed_encryption_topology
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" mixed-encryption)
  set_tests_properties(waterwall.l4_payload_mixed_encryption_topology PROPERTIES TIMEOUT 45)
  add_waterwall_test_labels(waterwall.l4_payload_mixed_encryption_topology "integration" "tunnels" "encryption" "proxy")
endif()
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_SOCKS5_CLIENT AND INCLUDE_TROJAN_CLIENT AND INCLUDE_TROJAN_SERVER
   AND INCLUDE_UDP_LISTENER AND INCLUDE_TCP_LISTENER AND INCLUDE_TCPCONNECTOR AND INCLUDE_TCP_UDP_CONNECTOR)
  add_waterwall_isolated_test(waterwall.l4_payload_pinned_relay_topology
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" pinned-relay)
  set_tests_properties(waterwall.l4_payload_pinned_relay_topology PROPERTIES TIMEOUT 90)
  add_waterwall_test_labels(waterwall.l4_payload_pinned_relay_topology "integration" "tunnels" "configuration" "proxy")
endif()
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND INCLUDE_TROJAN_SERVER AND INCLUDE_TCP_LISTENER AND INCLUDE_TCPCONNECTOR
   AND INCLUDE_UDP_CONNECTOR AND INCLUDE_TCP_UDP_CONNECTOR)
  add_waterwall_isolated_test(waterwall.l4_payload_proxy_topology
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" proxy)
  set_tests_properties(waterwall.l4_payload_proxy_topology PROPERTIES TIMEOUT 90)
  add_waterwall_test_labels(waterwall.l4_payload_proxy_topology "integration" "tunnels" "configuration" "proxy")
endif()
add_waterwall_integration_test(waterwall.trojan_password_tcp_loopback trojan_password_tcp_loopback)
add_waterwall_integration_test(waterwall.trojan_local_password_router_tcp_loopback trojan_local_password_router_tcp_loopback)
add_waterwall_expected_failure_integration_test(
  waterwall.trojan_local_password_router_rejects_wrong_password
  trojan_local_password_router_rejects_wrong_password
  "received finish before full response verification"
)
add_waterwall_integration_test(waterwall.trojan_fallback_invalid_probe_tcp_loopback trojan_fallback_invalid_probe_tcp_loopback)
add_waterwall_integration_test(waterwall.trojan_sha224_dest_protocol_tcp_loopback trojan_sha224_dest_protocol_tcp_loopback)
add_waterwall_integration_test(waterwall.trojan_dest_context_domain_resolve_tcp_loopback trojan_dest_context_domain_resolve_tcp_loopback)
add_waterwall_integration_test(waterwall.trojan_password_udp_loopback trojan_password_udp_loopback)
add_waterwall_integration_test(waterwall.trojan_dest_protocol_udp_loopback trojan_dest_protocol_udp_loopback)
if(TARGET TesterClient AND TARGET TesterServer AND TARGET TrojanClient AND TARGET TrojanServer)
  add_waterwall_integration_test_with_timeout(
    waterwall.tester_client_trojan_udp_direct tester_client_trojan_udp_direct 10)
endif()
if(TARGET TrojanClient AND TARGET TrojanServer AND TARGET UdpListener AND
   TARGET UdpConnector AND TARGET TcpListener AND TARGET TcpConnector AND
   TARGET TlsClient AND TARGET TlsServer)
  add_waterwall_probe_integration_test(waterwall.trojan_udp_size_probe trojan_udp_size_probe 25)
  add_waterwall_test_labels(waterwall.trojan_udp_size_probe "trojan" "udp" "framing")
endif()
add_waterwall_integration_test(waterwall.vless_uuid_tcp_loopback vless_uuid_tcp_loopback)
add_waterwall_integration_test(waterwall.vless_uuid_domain_tcp_loopback vless_uuid_domain_tcp_loopback)
add_waterwall_integration_test(waterwall.vless_dest_context_domain_resolve_tcp_loopback vless_dest_context_domain_resolve_tcp_loopback)
add_waterwall_integration_test(waterwall.vless_local_username_router_tcp_loopback vless_local_username_router_tcp_loopback)
add_waterwall_expected_failure_integration_test(
  waterwall.vless_local_username_router_rejects_wrong_password
  vless_local_username_router_rejects_wrong_password
  "received finish before full response verification"
)
add_waterwall_integration_test(waterwall.vless_fallback_invalid_probe_tcp_loopback vless_fallback_invalid_probe_tcp_loopback)
add_waterwall_integration_test(waterwall.vless_uuid_udp_loopback vless_uuid_udp_loopback)
add_waterwall_integration_test(waterwall.vless_auth_tcp_loopback vless_auth_tcp_loopback)
add_waterwall_integration_test(waterwall.vless_auth_udp_loopback vless_auth_udp_loopback)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET TrojanServer AND TARGET VlessServer AND TARGET Socks5Server AND
   TARGET TcpListener AND TARGET TcpUdpListener AND TARGET UdpConnector AND
   TARGET AuthenticationClient AND TARGET AuthenticationServer)
  foreach(protocol IN ITEMS trojan vless socks5)
    set(udp_ip_case waterwall.${protocol}server_udp_distinct_ip_probe)
    add_waterwall_probe_integration_test(${udp_ip_case} authenticated_udp_distinct_ip_probe 25)
    set_tests_properties(${udp_ip_case} PROPERTIES ENVIRONMENT "WATERWALL_AUTH_UDP_PROTOCOL=${protocol}")
    add_waterwall_test_labels(${udp_ip_case} "authentication" "udp")
  endforeach()
endif()
add_waterwall_integration_test(waterwall.softiplimiter_vless_tcp_loopback softiplimiter_vless_tcp_loopback)
add_waterwall_integration_test(waterwall.softiplimiter_trojan_tcp_loopback softiplimiter_trojan_tcp_loopback)
add_waterwall_probe_integration_test(waterwall.softiplimiter_vless_reject_distinct_ip_probe softiplimiter_vless_reject_distinct_ip_probe 10)
add_waterwall_integration_test(waterwall.softiplimiter_identification_failure_passthrough softiplimiter_identification_failure_passthrough)
add_waterwall_probe_integration_test(waterwall.softiplimiter_identification_failure_close_probe softiplimiter_identification_failure_close_probe 10)

# The protocol peer is socket-connected, so ordinary server/TLS nodes cannot
# mask TrojanClient capability. strace checks actual positive splice transfers.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(protocol IN ITEMS tcp udp)
    foreach(splice_mode IN ITEMS true false)
      add_waterwall_isolated_test(waterwall.trojanclient_${protocol}_splice_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/trojanclient_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${protocol}" "${splice_mode}")
      set_tests_properties(waterwall.trojanclient_${protocol}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.trojanclient_${protocol}_splice_${splice_mode} "integration" "tunnels")
      add_waterwall_case_resource_lock(waterwall.trojanclient_${protocol}_splice_${splice_mode} trojanclient_splice)
    endforeach()
  endforeach()
endif()
# The protocol peer is socket-connected, so ordinary server/TLS nodes cannot
# mask VlessClient capability. strace checks actual positive splice transfers.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(protocol IN ITEMS tcp udp)
    foreach(splice_mode IN ITEMS true false)
      add_waterwall_isolated_test(waterwall.vlessclient_${protocol}_splice_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/vlessclient_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${protocol}" "${splice_mode}")
      set_tests_properties(waterwall.vlessclient_${protocol}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.vlessclient_${protocol}_splice_${splice_mode} "integration" "tunnels")
      add_waterwall_case_resource_lock(waterwall.vlessclient_${protocol}_splice_${splice_mode} vlessclient_splice)
    endforeach()
  endforeach()
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(protocol IN ITEMS tcp tcp_db tcp_noauth udp udp_noauth fallback fallback_http)
    foreach(splice_mode IN ITEMS true false)
      add_waterwall_isolated_test(waterwall.trojanserver_${protocol}_splice_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/trojanserver_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${protocol}" "${splice_mode}")
      set_tests_properties(waterwall.trojanserver_${protocol}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.trojanserver_${protocol}_splice_${splice_mode} "integration" "tunnels")
      add_waterwall_case_resource_lock(waterwall.trojanserver_${protocol}_splice_${splice_mode} trojanserver_splice)
    endforeach()
  endforeach()
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(protocol IN ITEMS tcp tcp_db tcp_db_bandwidth tcp_noauth udp udp_db_bandwidth udp_noauth fallback fallback_http)
    if(protocol STREQUAL "tcp_db_bandwidth" AND NOT TARGET APIServer)
      continue()
    endif()
    set(vless_udp_options)
    if(protocol STREQUAL "udp" AND TARGET HeaderServer)
      list(APPEND vless_udp_options "--check-override")
    endif()
    foreach(splice_mode IN ITEMS true false)
      add_waterwall_isolated_test(waterwall.vlessserver_${protocol}_splice_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/vlessserver_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${protocol}" "${splice_mode}" ${vless_udp_options})
      set_tests_properties(waterwall.vlessserver_${protocol}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.vlessserver_${protocol}_splice_${splice_mode} "integration" "tunnels")
      add_waterwall_case_resource_lock(waterwall.vlessserver_${protocol}_splice_${splice_mode} vlessserver_splice)
    endforeach()
  endforeach()
endif()

# Short independent-peer checks use the same pinned sing-box executable as
# VMess, including builds that omit both VMess nodes.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  include("${CMAKE_CURRENT_LIST_DIR}/SingBoxReference.cmake")
  function(add_waterwall_sing_box_proxy_interop proxy role network)
    waterwall_add_sing_box_reference()
    set(test_name "waterwall.${proxy}_sing_box_${role}_${network}")
    add_waterwall_isolated_test(${test_name}
      "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/singbox_proxy_interop.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${WATERWALL_VMESS_SING_BOX_REFERENCE}"
      --proxy "${proxy}" --role "${role}" --network "${network}")
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 25)
    add_waterwall_test_labels(${test_name}
      "integration" "tunnels" "interoperability" "sing-box" "${proxy}" "${role}" "${network}")
    if(NOT WATERWALL_ENABLE_INTEGRATION_TEST_NETNS)
      set_tests_properties(${test_name} PROPERTIES RESOURCE_LOCK waterwall_sing_box_proxy_ports)
    endif()
  endfunction()

  foreach(proxy IN ITEMS trojan vless)
    if(proxy STREQUAL "trojan")
      set(proxy_node Trojan)
    else()
      set(proxy_node Vless)
    endif()
    if(TARGET ${proxy_node}Client AND TARGET TcpConnector AND
       (proxy STREQUAL "vless" OR TARGET TlsClient))
      if(TARGET TcpListener)
        add_waterwall_sing_box_proxy_interop("${proxy}" client tcp)
      endif()
      if(TARGET UdpListener)
        add_waterwall_sing_box_proxy_interop("${proxy}" client udp)
      endif()
    endif()
    if(TARGET ${proxy_node}Server AND TARGET TcpListener AND
       (proxy STREQUAL "vless" OR TARGET TlsServer))
      if(TARGET TcpConnector)
        add_waterwall_sing_box_proxy_interop("${proxy}" server tcp)
      endif()
      if(TARGET UdpConnector)
        add_waterwall_sing_box_proxy_interop("${proxy}" server udp)
      endif()
    endif()
  endforeach()
endif()
