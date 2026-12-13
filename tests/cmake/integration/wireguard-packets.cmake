# Explicit integration registrations; preserve namespace and family variants.
add_waterwall_integration_test(waterwall.wireguard_udpconnector_packet_roundtrip wireguard_udpconnector_packet_roundtrip)
if(LINUX AND NOT CMAKE_CROSSCOMPILING AND WATERWALL_ENABLE_INTEGRATION_TEST_NETNS
   AND INCLUDE_UDP_LISTENER AND INCLUDE_ROUTER AND INCLUDE_WIREGUARD_SERVER
   AND INCLUDE_PACKETS_TO_STREAM AND INCLUDE_TCPCONNECTOR)
  add_waterwall_isolated_test(waterwall.wireguard_server_branch_startup "${PYTHON3_EXECUTABLE}"
    "${WATERWALL_TEST_SOURCE_ROOT}/wireguard_server_branch_startup.py" "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
  set_tests_properties(waterwall.wireguard_server_branch_startup PROPERTIES TIMEOUT 30)
  add_waterwall_test_labels(waterwall.wireguard_server_branch_startup "integration" "tunnels" "wireguard")
endif()
add_waterwall_integration_test(waterwall.wireguard_tcpcarrier_packet_roundtrip wireguard_tcpcarrier_packet_roundtrip)
add_waterwall_test_labels(waterwall.wireguard_tcpcarrier_packet_roundtrip "wireguard")

# Only the dedicated test executable supports forced load. The junk-packet
# probe below uses the ordinary executable even though it shares the relay.
if(TARGET "${WATERWALL_LOAD_TEST_TARGET}")
  block(SCOPE_FOR VARIABLES)
    set(WATERWALL_TEST_TARGET "${WATERWALL_LOAD_TEST_TARGET}")
    add_waterwall_integration_test(waterwall.wireguard_tcpcarrier_cookie_roundtrip wireguard_tcpcarrier_packet_roundtrip)
    set_tests_properties(waterwall.wireguard_tcpcarrier_cookie_roundtrip PROPERTIES
      ENVIRONMENT "WATERWALL_TEST_FORCE_SYSTEM_LOAD=1")
    add_waterwall_test_labels(waterwall.wireguard_tcpcarrier_cookie_roundtrip "wireguard" "cookies" "overload")
    add_waterwall_wireguard_cookie_test(waterwall.wireguard_cookie_overload_roundtrip wireguard_cookie_overload_roundtrip)
    foreach(workers IN ITEMS 1 4)
      set(test_name "waterwall.wireguard_cookie_source_port_${workers}")
      add_waterwall_isolated_test(${test_name} "${BASH_EXECUTABLE}"
        "${WATERWALL_TEST_SOURCE_ROOT}/run_wireguard_cookie_case.sh"
        "${WATERWALL_TEST_SOURCE_ROOT}/run_waterwall_case.sh" "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
        "${WATERWALL_TEST_SOURCE_ROOT}/cases/wireguard_cookie_overload_roundtrip" "30" "${PYTHON3_EXECUTABLE}" "endpoint" "${workers}")
      set_tests_properties(${test_name} PROPERTIES TIMEOUT 120 RESOURCE_LOCK waterwall_wireguard_cookie_ports)
      add_waterwall_test_labels(${test_name} "integration" "tunnels" "wireguard" "security" "cookies" "overload")
    endforeach()
  endblock()
endif()

add_waterwall_isolated_test(waterwall.wireguard_junk_packet_roundtrip "${BASH_EXECUTABLE}"
  "${WATERWALL_TEST_SOURCE_ROOT}/run_wireguard_cookie_case.sh"
  "${WATERWALL_TEST_SOURCE_ROOT}/run_waterwall_case.sh" "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
  "${WATERWALL_TEST_SOURCE_ROOT}/cases/wireguard_junk_packet_roundtrip" "30" "${PYTHON3_EXECUTABLE}" "junk")
set_tests_properties(waterwall.wireguard_junk_packet_roundtrip PROPERTIES TIMEOUT 120)
add_waterwall_test_labels(waterwall.wireguard_junk_packet_roundtrip "integration" "tunnels" "wireguard")
add_waterwall_integration_test(waterwall.wireguard_auth_tcp_loopback wireguard_auth_tcp_loopback)
add_waterwall_integration_test(waterwall.wireguard_auth_udp_loopback wireguard_auth_udp_loopback)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET WireGuardServer)
  foreach(workers IN ITEMS 1 4)
    set(test_name "waterwall.wireguard_kernel_peer_${workers}")
    set(rekey_test_name "waterwall.wireguard_kernel_peer_rekey_${workers}")
    if(WATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS)
      set(peer_command "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/wireguard_kernel_peer.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --workers "${workers}")
      add_waterwall_netns_test(${test_name} ${peer_command})
      set_tests_properties(${test_name} PROPERTIES TIMEOUT 55 SKIP_RETURN_CODE 77)
      add_waterwall_netns_test(${rekey_test_name} ${peer_command} --rekey)
      set_tests_properties(${rekey_test_name} PROPERTIES TIMEOUT 240 SKIP_RETURN_CODE 77)
    else()
      foreach(peer_test IN ITEMS ${test_name} ${rekey_test_name})
        add_waterwall_skipped_integration_test(${peer_test}
          "Kernel WireGuard peer requires enabled Linux privileged tests")
      endforeach()
    endif()
    add_waterwall_test_labels(${test_name} "integration" "privileged" "wireguard" "interoperability")
    add_waterwall_test_labels(${rekey_test_name} "integration" "privileged" "wireguard" "interoperability")
  endforeach()
endif()

if(TARGET UdpListener AND TARGET WireGuardClient AND TARGET BlackHole)
  add_waterwall_expected_failure_integration_test(
    waterwall.wireguard_client_multiple_peers
    wireguard_client_multiple_peers
    "WireGuardClient: requires privatekey"
  )
endif()

if(TARGET TesterClient AND TARGET WireGuardServer AND TARGET BlackHole)
  foreach(variant IN ITEMS connection_missing_auth server_missing_mode server_bad_mode packet_overlapping_ranges)
    set(test_name "waterwall.wireguard_${variant}")
    add_waterwall_isolated_test(${test_name}
      "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/wireguard_server_config_test.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${variant}")
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 120)
    add_waterwall_test_labels(${test_name} "integration" "tunnels" "wireguard" "negative")
    if(variant STREQUAL "connection_missing_auth")
      add_waterwall_case_resource_lock(${test_name} wireguard_auth_udp_loopback)
    else()
      add_waterwall_case_resource_lock(${test_name} wireguard_udpconnector_packet_roundtrip)
    endif()
  endforeach()
endif()
