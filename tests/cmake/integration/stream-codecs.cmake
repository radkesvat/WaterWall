# Explicit integration registrations; preserve namespace and family variants.
add_waterwall_integration_test(waterwall.disturber_passthrough disturber_passthrough)
add_waterwall_integration_test(waterwall.obfuscator_roundtrip obfuscator_roundtrip)
add_waterwall_integration_test(waterwall.obfuscator_tls_record_roundtrip obfuscator_tls_record_roundtrip)
add_waterwall_integration_test(waterwall.encryption_roundtrip encryption_roundtrip)
add_waterwall_integration_test(waterwall.encryption_small_frame_roundtrip encryption_small_frame_roundtrip)
add_waterwall_integration_test(waterwall.bgp4_roundtrip bgp4_roundtrip)
add_waterwall_integration_test(waterwall.bgp4_tcp_splice_roundtrip bgp4_tcp_splice_roundtrip)
set_tests_properties(waterwall.bgp4_tcp_splice_roundtrip PROPERTIES ENVIRONMENT "WATERWALL_TEST_SPLICE=true")
add_waterwall_integration_test(waterwall.bgp4_tcp_no_splice_roundtrip bgp4_tcp_splice_roundtrip)
set_tests_properties(waterwall.bgp4_tcp_no_splice_roundtrip PROPERTIES ENVIRONMENT "WATERWALL_TEST_SPLICE=false")
add_waterwall_integration_test(waterwall.keepalive_roundtrip keepalive_roundtrip)
if(TARGET StreamFragmenter AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(fragmenter_mode IN ITEMS counter timed)
    foreach(splice_mode IN ITEMS true false)
      foreach(wait_for_est IN ITEMS false true)
        set(fragmenter_case waterwall.streamfragmenter_${fragmenter_mode}_splice_${splice_mode})
        if(wait_for_est)
          string(APPEND fragmenter_case "_wait_est")
        endif()
        add_waterwall_isolated_test(${fragmenter_case}
          "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/streamfragmenter_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}" "${fragmenter_mode}" "${wait_for_est}")
        set_tests_properties(${fragmenter_case} PROPERTIES TIMEOUT 60)
        add_waterwall_test_labels(${fragmenter_case} "integration" "tunnels")
      endforeach()
    endforeach()
  endforeach()
  foreach(splice_mode IN ITEMS true false)
    foreach(tls_case IN ITEMS roundtrip deadline pending)
      set(fragmenter_case waterwall.streamfragmenter_tls_${tls_case}_splice_${splice_mode})
      add_waterwall_isolated_test(${fragmenter_case}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/streamfragmenter_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}" "tls_${tls_case}")
      set_tests_properties(${fragmenter_case} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(${fragmenter_case} "integration" "tunnels" "tls")
    endforeach()
  endforeach()
endif()

add_waterwall_integration_test(waterwall.obfuscator_tcp_loopback obfuscator_tcp_loopback)

add_waterwall_integration_test(waterwall.connection_fisher_roundtrip connection_fisher_roundtrip)
add_waterwall_integration_test(waterwall.connection_fisher_encryption_roundtrip connection_fisher_encryption_roundtrip)

# Exercise framed transforms and limiters across real TCP sockets.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND TARGET TcpListener AND TARGET TcpConnector)
  foreach(mode IN ITEMS observer constant port v1 v2 protocol keepalive keepalive_client keepalive_server keepalive_client_watchdog keepalive_client_timeout
      softiplimiter_vless softiplimiter_trojan speedlimit_line speedlimit_worker speedlimit_all connectionfisher)
    if((mode MATCHES "^keepalive" AND TARGET KeepAliveClient AND TARGET KeepAliveServer)
       OR (mode STREQUAL "observer" AND TARGET Template AND TARGET LoggerTunnel AND TARGET BlackHole)
       OR (mode MATCHES "^(constant|port|v1|v2)$" AND TARGET HeaderServer)
       OR (mode STREQUAL "protocol" AND TARGET HeaderClient AND TARGET HeaderServer)
       OR (mode MATCHES "^softiplimiter" AND TARGET SoftIpLimiter)
       OR (mode MATCHES "^speedlimit" AND TARGET SpeedLimit)
       OR (mode STREQUAL "connectionfisher" AND TARGET ConnectionFisherClient AND TARGET ConnectionFisherServer))
      foreach(splice_mode IN ITEMS true false)
        add_waterwall_isolated_test(waterwall.framed_${mode}_splice_${splice_mode}
          "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/framed_splice_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${mode}" "${splice_mode}")
        set_tests_properties(waterwall.framed_${mode}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
        add_waterwall_test_labels(waterwall.framed_${mode}_splice_${splice_mode} "integration" "tunnels" "splice")
        add_waterwall_host_port_lock(waterwall.framed_${mode}_splice_${splice_mode} framed_tcp_splice)
      endforeach()
    endif()
  endforeach()
endif()

# Use a PROXY-aware external peer to check HeaderClient's emitted header bytes.
foreach(splice_mode IN ITEMS true false)
  add_waterwall_isolated_test(waterwall.headerclient_tcp_splice_${splice_mode}
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/headerclient_splice_integration.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}")
  set_tests_properties(waterwall.headerclient_tcp_splice_${splice_mode} PROPERTIES TIMEOUT 60)
  add_waterwall_test_labels(waterwall.headerclient_tcp_splice_${splice_mode} "integration" "tunnels")
  add_waterwall_case_resource_lock(waterwall.headerclient_tcp_splice_${splice_mode} headerclient_tcp_splice)
endforeach()
