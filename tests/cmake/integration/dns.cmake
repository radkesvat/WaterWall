add_waterwall_isolated_test(waterwall.dns_slow_answer
  "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/dns_slow_answer_test.py"
  "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
set_tests_properties(waterwall.dns_slow_answer PROPERTIES TIMEOUT 60)
add_waterwall_test_labels(waterwall.dns_slow_answer "integration" "tunnels" "socks" "dns")
add_waterwall_case_resource_lock(waterwall.dns_slow_answer dns_slow_answer)
if(TARGET DomainResolver AND TARGET Bridge AND TARGET TesterClient AND TARGET TesterServer)
  add_waterwall_integration_test(waterwall.domainresolver_packet_bridge_roundtrip domainresolver_packet_bridge_roundtrip)
  add_waterwall_test_labels(waterwall.domainresolver_packet_bridge_roundtrip "dns" "packet")
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET TcpListener AND TARGET TcpConnector AND TARGET DomainResolver)
  foreach(mode IN ITEMS ordinary splice)
    set(dispatch_case waterwall.tcp_dispatch_${mode})
    add_waterwall_netns_test(${dispatch_case}
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/domainresolver_transport_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "tcp-dispatch-${mode}")
    set_tests_properties(${dispatch_case} PROPERTIES TIMEOUT 45)
    add_waterwall_test_labels(${dispatch_case} "integration" "tunnels" "tcp" "dns" "lifetime")
  endforeach()
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET DomainResolver AND TARGET TcpUdpConnector AND TARGET Socks5Server AND TARGET Router)
  if(INCLUDE_TCP_LISTENER AND INCLUDE_TCPCONNECTOR AND INCLUDE_TCP_UDP_CONNECTOR AND INCLUDE_BLACKHOLE)
    set(dns_behaviour_config_consumers TcpConnector TcpUdpConnector Router)
    if(INCLUDE_UDP_LISTENER AND INCLUDE_UDP_CONNECTOR)
      list(APPEND dns_behaviour_config_consumers UdpConnector)
    endif()
    foreach(consumer IN ITEMS Socks5Client TrojanClient VlessClient VmessClient HttpProxyClient
        ConnectionToPackets)
      if(TARGET ${consumer})
        list(APPEND dns_behaviour_config_consumers ${consumer})
      endif()
    endforeach()
    add_waterwall_isolated_test(waterwall.domainresolver_configuration
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/domainresolver_configuration_test.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" ${dns_behaviour_config_consumers})
    # Allow cumulative packed startup cost across all enabled consumers.
    # Each launch still has its own startup deadline.
    set_tests_properties(waterwall.domainresolver_configuration PROPERTIES TIMEOUT 600)
    add_waterwall_test_labels(waterwall.domainresolver_configuration "integration" "tunnels" "dns")
    add_waterwall_host_port_lock(waterwall.domainresolver_configuration domainresolver_transport)
  endif()
  foreach(mode IN ITEMS omitted native direct direct6 chain chain-sniff chain-default shared shared-explicit shared-vless router-payload-first vless isolation rejected pinned vless-pinned http-pinned http-pinned-resolve ctp-pinned)
    if(mode MATCHES "vless" AND NOT (TARGET VlessClient AND TARGET VlessServer AND TARGET TlsClient AND TARGET TlsServer))
      continue()
    endif()
    if((mode MATCHES "^http-pinned" AND NOT (TARGET HttpProxyClient AND TARGET UdpConnector)) OR
       (mode STREQUAL "ctp-pinned" AND NOT (TARGET ConnectionToPackets AND TARGET PacketsToConnection)))
      continue()
    endif()
    set(resolver_case waterwall.domainresolver_transport_${mode})
    set(resolver_command
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/domainresolver_transport_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${mode}")
    if(mode MATCHES "^(native|direct)$" AND TARGET TcpUdpListener AND TARGET UdpConnector)
      list(APPEND resolver_command "--check-fixed-udp")
    endif()
    if(mode STREQUAL "ctp-pinned")
      # This variant assigns an additional address to loopback.
      add_waterwall_netns_test(${resolver_case} ${resolver_command})
    else()
      add_waterwall_isolated_test(${resolver_case} ${resolver_command})
    endif()
    set_tests_properties(${resolver_case} PROPERTIES TIMEOUT 60)
    add_waterwall_test_labels(${resolver_case} "integration" "tunnels" "dns")
    add_waterwall_host_port_lock(${resolver_case} domainresolver_transport)
  endforeach()
  foreach(consumer IN ITEMS tcp combined router ctp vless vmess trojan socks http)
    if((consumer STREQUAL "ctp" AND NOT (TARGET ConnectionToPackets AND TARGET PacketsToConnection)) OR
       (consumer STREQUAL "vless" AND NOT (TARGET VlessClient AND TARGET VlessServer)) OR
       (consumer STREQUAL "vmess" AND NOT (TARGET VmessClient AND TARGET VmessServer)) OR
       (consumer STREQUAL "trojan" AND NOT (TARGET TrojanClient AND TARGET TrojanServer)) OR
       (consumer STREQUAL "socks" AND NOT (TARGET Socks5Client AND TARGET TcpUdpListener)) OR
       (consumer STREQUAL "http" AND NOT (TARGET HttpProxyClient AND TARGET HttpProxyServer)))
      continue()
    endif()
    foreach(mode IN ITEMS native direct chain disabled)
      set(resolver_case waterwall.dns_behaviour_${consumer}_${mode})
      add_waterwall_isolated_test(${resolver_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/domainresolver_transport_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "embedded-${consumer}-${mode}")
      set_tests_properties(${resolver_case} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(${resolver_case} "integration" "tunnels" "dns")
      add_waterwall_host_port_lock(${resolver_case} domainresolver_transport)
    endforeach()
  endforeach()
  if(TARGET UdpListener AND TARGET UdpConnector)
    foreach(mode IN ITEMS native direct chain disabled)
      set(resolver_case waterwall.dns_behaviour_udp_balancing_${mode})
      add_waterwall_isolated_test(${resolver_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/domainresolver_transport_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "udp-balancing-${mode}")
      set_tests_properties(${resolver_case} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(${resolver_case} "integration" "tunnels" "dns" "udp")
      add_waterwall_host_port_lock(${resolver_case} domainresolver_transport)
    endforeach()
  endif()
endif()
