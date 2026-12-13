add_waterwall_expected_failure_integration_test(
  waterwall.device_fragment_policy_invalid device_fragment_policy_invalid
  "Device source fragment-policy must be reassemble or preserve-fragments")
add_waterwall_privileged_probe_integration_test(
  waterwall.device_fragment_preserve_stack_roundtrip device_fragment_preserve_stack_roundtrip 20)
add_waterwall_privileged_probe_integration_test(
  waterwall.device_fragment_normalized_sink device_fragment_normalized_sink 20)
add_waterwall_privileged_probe_integration_test(
  waterwall.device_fragment_normalized_roundtrip device_fragment_normalized_roundtrip 25)
add_waterwall_privileged_probe_integration_test(
  waterwall.device_fragment_raw_forward device_fragment_raw_forward 20)
add_waterwall_privileged_probe_integration_test(
  waterwall.tundevice_write_mtu tundevice_write_mtu 20)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  if(WATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS)
    add_waterwall_netns_test(waterwall.tundevice_gso_live
      "${BASH_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/cases/tundevice_gso_live/run.sh"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
      "${CMAKE_CURRENT_SOURCE_DIR}/cases/tundevice_gso_live"
      "${PYTHON3_EXECUTABLE}")
    set_tests_properties(waterwall.tundevice_gso_live PROPERTIES
      TIMEOUT 180
      SKIP_RETURN_CODE 77)
    add_waterwall_case_resource_lock(waterwall.tundevice_gso_live tundevice_gso_live)
  else()
    add_waterwall_skipped_integration_test(waterwall.tundevice_gso_live
      "privileged TUN GSO integration requires enabled Linux privileged tests")
  endif()
  add_waterwall_test_labels(waterwall.tundevice_gso_live "integration" "linux" "privileged" "tundevice" "gso")

  if(WATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS)
    add_test(NAME waterwall.tundevice_tcp_chain
      COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tun_tcp_chain.py"
        --binary "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --mode integration)
    set_tests_properties(waterwall.tundevice_tcp_chain PROPERTIES
      TIMEOUT 240
      SKIP_RETURN_CODE 77)
    add_waterwall_case_resource_lock(waterwall.tundevice_tcp_chain tun_tcp_chain)
  else()
    add_waterwall_skipped_integration_test(waterwall.tundevice_tcp_chain
      "TUN TCP chain integration requires -DWATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS=ON")
  endif()
  add_waterwall_test_labels(waterwall.tundevice_tcp_chain
    "integration" "linux" "privileged" "tundevice" "gso" "tcp-chain"
    "network-isolated" "self-managed-network-namespace")

  if(WATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS)
    add_test(NAME waterwall.tundevice_trusted_checksum
      COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tun_trusted_checksum.py"
        --binary "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
    set_tests_properties(waterwall.tundevice_trusted_checksum PROPERTIES TIMEOUT 150 SKIP_RETURN_CODE 77)
    add_waterwall_case_resource_lock(waterwall.tundevice_trusted_checksum tun_trusted_checksum)
  else()
    add_waterwall_skipped_integration_test(waterwall.tundevice_trusted_checksum
      "TUN checksum integration requires enabled Linux privileged tests")
  endif()
  add_waterwall_test_labels(waterwall.tundevice_trusted_checksum
    "integration" "linux" "privileged" "tundevice" "checksum"
    "network-isolated" "self-managed-network-namespace")

  if(WATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS AND WATERWALL_ENABLE_TUN_TCP_SPEEDTEST)
    add_test(NAME waterwall.speedtest_tundevice_tcp_chain
      COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tun_tcp_chain.py"
        --binary "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --mode speed)
    set_tests_properties(waterwall.speedtest_tundevice_tcp_chain PROPERTIES
      TIMEOUT 360
      SKIP_RETURN_CODE 77
      RUN_SERIAL TRUE)
    add_waterwall_case_resource_lock(waterwall.speedtest_tundevice_tcp_chain tun_tcp_chain)
  else()
    add_waterwall_skipped_integration_test(waterwall.speedtest_tundevice_tcp_chain
      "TUN TCP chain speed test requires -DWATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS=ON and -DWATERWALL_ENABLE_TUN_TCP_SPEEDTEST=ON")
  endif()
  add_waterwall_test_labels(waterwall.speedtest_tundevice_tcp_chain
    "integration" "linux" "privileged" "speedtest" "tundevice" "gso"
    "network-isolated" "self-managed-network-namespace")
endif()

add_waterwall_privileged_probe_integration_test(waterwall.socket_manager_tcp_wildcard_specific_tun socket_manager_tcp_wildcard_specific_tun 15)
add_waterwall_privileged_probe_integration_test(waterwall.socket_manager_udp_wildcard_specific_tun socket_manager_udp_wildcard_specific_tun 15)
add_waterwall_privileged_probe_integration_test(waterwall.socket_manager_tcp_range_socket_wildcard_specific_tun socket_manager_tcp_range_socket_wildcard_specific_tun 15)
add_waterwall_privileged_probe_integration_test(waterwall.socket_manager_udp_range_socket_wildcard_specific_tun socket_manager_udp_range_socket_wildcard_specific_tun 15)
add_waterwall_iptables_recovery_integration_test(waterwall.socket_manager_iptables_crash_recovery)

if(LINUX AND NOT CMAKE_CROSSCOMPILING AND TARGET TcpListener AND TARGET TcpConnector
   AND TARGET UdpListener AND TARGET UdpConnector)
  foreach(protocol IN ITEMS tcp udp)
    # Always isolate: this case creates veth interfaces and nested client namespaces.
    add_test(NAME waterwall.socket_manager_${protocol}_interface_scope
      COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
        "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/socket_manager_interface_scope_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${protocol}")
    set_tests_properties(waterwall.socket_manager_${protocol}_interface_scope PROPERTIES
      TIMEOUT 60 LABELS "integration;linux;socket-manager;network-isolated")
  endforeach()
endif()

if(LINUX AND WATERWALL_ENABLE_PRIVILEGED_INTEGRATION_TESTS)
  if(TARGET RawSocket AND TARGET FakeTcpHeaderClient AND TARGET FakeTcpHeaderServer AND TARGET IpOverrider
     AND TARGET TunDevice)
    add_test(NAME waterwall.fake_tcp_header_mixed_packet_roundtrip
      COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
        "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_mixed_packet_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
    set_tests_properties(waterwall.fake_tcp_header_mixed_packet_roundtrip PROPERTIES
      TIMEOUT 90 LABELS "integration;linux;privileged;tun;capture;fake-tcp;network-isolated")
    if(TARGET EncryptionClient AND TARGET EncryptionServer)
      add_test(NAME waterwall.fake_tcp_header_encrypted_mixed_packet_roundtrip
        COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
          "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_mixed_packet_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --encrypted)
      set_tests_properties(waterwall.fake_tcp_header_encrypted_mixed_packet_roundtrip PROPERTIES
        TIMEOUT 90 LABELS "integration;linux;privileged;tun;capture;fake-tcp;encryption;network-isolated")
    endif()
  endif()
  if(TARGET RawSocket AND TARGET FakeTcpHeaderClient AND TARGET FakeTcpHeaderServer AND TARGET IpOverrider
     AND TARGET ConnectionToPackets AND TARGET PacketsToConnection
     AND TARGET UdpListener AND TARGET UdpConnector)
    add_test(NAME waterwall.fake_tcp_header_raw_roundtrip
      COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
        "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_raw_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
    set_tests_properties(waterwall.fake_tcp_header_raw_roundtrip PROPERTIES
      TIMEOUT 90 LABELS "integration;linux;privileged;capture;fake-tcp;network-isolated")
    if(TARGET EncryptionClient AND TARGET EncryptionServer)
      add_test(NAME waterwall.fake_tcp_header_encrypted_raw_roundtrip
        COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
          "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_raw_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --encrypted)
      set_tests_properties(waterwall.fake_tcp_header_encrypted_raw_roundtrip PROPERTIES
        TIMEOUT 90 LABELS "integration;linux;privileged;capture;fake-tcp;encryption;network-isolated")
    endif()
    if(TARGET TcpListener AND TARGET TcpConnector)
      add_test(NAME waterwall.fake_tcp_header_raw_tcp_roundtrip
        COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
          "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_raw_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --tcp)
      set_tests_properties(waterwall.fake_tcp_header_raw_tcp_roundtrip PROPERTIES
        TIMEOUT 90 LABELS "integration;linux;privileged;capture;fake-tcp;tcp;network-isolated")
    endif()
    add_test(NAME waterwall.fake_tcp_header_raw_multiqueue_roundtrip
      COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
        "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_raw_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --multi-queue)
    set_tests_properties(waterwall.fake_tcp_header_raw_multiqueue_roundtrip PROPERTIES
      TIMEOUT 90 LABELS "integration;linux;privileged;capture;fake-tcp;network-isolated")
    if(TARGET TunDevice)
      add_test(NAME waterwall.fake_tcp_header_tun_roundtrip
        COMMAND "${BASH_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
          "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/fake_tcp_header_raw_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --tun)
      set_tests_properties(waterwall.fake_tcp_header_tun_roundtrip PROPERTIES
        TIMEOUT 90 LABELS "integration;linux;privileged;tun;capture;fake-tcp;network-isolated")
    endif()
  endif()
  # This test mutates firewall rules, so always isolate it even when ordinary
  # integration tests have explicitly selected host-serial mode.
  add_test(
    NAME waterwall.capture_linux_notrack
    COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_in_network_namespace.sh"
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/capture_linux_notrack_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
  )
  set_tests_properties(waterwall.capture_linux_notrack PROPERTIES
    TIMEOUT 60
    LABELS "integration;linux;privileged;capture;nfqueue;network-isolated"
  )
  add_test(
    NAME waterwall.capture_linux_protocols_bypass
    COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_in_network_namespace.sh"
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/capture_linux_notrack_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --exclude-protocols
  )
  set_tests_properties(waterwall.capture_linux_protocols_bypass PROPERTIES
    TIMEOUT 60
    LABELS "integration;linux;privileged;capture;nfqueue;conntrack;network-isolated"
  )
  if(TARGET RawSocket AND TARGET Ping6Server AND TARGET PacketsToStream AND TARGET TcpConnector)
    foreach(queue_mode IN ITEMS multi single)
      add_test(
        NAME waterwall.capture_linux_queues_${queue_mode}
        COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_in_network_namespace.sh"
          "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/capture_linux_notrack_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" --queue-mode ${queue_mode}
      )
      set_tests_properties(waterwall.capture_linux_queues_${queue_mode} PROPERTIES
        TIMEOUT 180
        LABELS "integration;linux;privileged;capture;nfqueue;multiqueue;network-isolated"
      )
    endforeach()
  endif()
  add_test(
    NAME waterwall.raw_linux_notrack
    COMMAND "${BASH_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_in_network_namespace.sh"
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/raw_linux_notrack_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
  )
  set_tests_properties(waterwall.raw_linux_notrack PROPERTIES
    TIMEOUT 60
    LABELS "integration;linux;privileged;raw;conntrack;network-isolated"
  )
endif()
