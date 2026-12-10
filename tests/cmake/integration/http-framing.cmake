# Explicit integration registrations; preserve namespace and family variants.
add_waterwall_integration_test(waterwall.halfduplex_roundtrip halfduplex_roundtrip)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(splice_mode IN ITEMS true false)
    add_waterwall_isolated_test(waterwall.halfduplex_tcp_splice_${splice_mode}
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_splice_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}")
    set_tests_properties(waterwall.halfduplex_tcp_splice_${splice_mode} PROPERTIES TIMEOUT 60)
    add_waterwall_test_labels(waterwall.halfduplex_tcp_splice_${splice_mode} "integration" "tunnels")
    add_waterwall_case_resource_lock(waterwall.halfduplex_tcp_splice_${splice_mode} halfduplex_splice)
    add_waterwall_isolated_test(waterwall.halfduplex_tcp_response_close_${splice_mode}
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_splice_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}" "server-close")
    set_tests_properties(waterwall.halfduplex_tcp_response_close_${splice_mode} PROPERTIES TIMEOUT 60)
    add_waterwall_test_labels(waterwall.halfduplex_tcp_response_close_${splice_mode} "integration" "tunnels")
    add_waterwall_case_resource_lock(waterwall.halfduplex_tcp_response_close_${splice_mode} halfduplex_response_close)
    foreach(path_mode IN ITEMS separate same)
      add_waterwall_isolated_test(waterwall.halfduplex_tcp_${path_mode}_paths_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${splice_mode}" "server-close" "--paths" "${path_mode}")
      set_tests_properties(waterwall.halfduplex_tcp_${path_mode}_paths_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.halfduplex_tcp_${path_mode}_paths_${splice_mode} "integration" "tunnels")
      add_waterwall_case_resource_lock(waterwall.halfduplex_tcp_${path_mode}_paths_${splice_mode} halfduplex_paths)
    endforeach()
  endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND WATERWALL_ENABLE_INTEGRATION_TEST_NETNS AND
   TARGET HalfDuplexServer AND TARGET TcpListener AND TARGET TcpConnector)
  if(TARGET HalfDuplexClient)
    add_waterwall_isolated_test(waterwall.halfduplex_tcp_delayed_upload
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_splice_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" true delayed-upload)
    set_tests_properties(waterwall.halfduplex_tcp_delayed_upload PROPERTIES TIMEOUT 45)
    add_waterwall_test_labels(waterwall.halfduplex_tcp_delayed_upload "integration" "tunnels" "halfduplex")
  endif()
  foreach(upload_workers IN ITEMS 1 2)
    set(upload_close_case waterwall.halfduplex_tcp_upload_close_workers_${upload_workers})
    add_waterwall_isolated_test(${upload_close_case}
      "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_splice_integration.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" true upload-close --workers ${upload_workers})
    set_tests_properties(${upload_close_case} PROPERTIES TIMEOUT 45)
    add_waterwall_test_labels(${upload_close_case} "integration" "tunnels" "halfduplex")
  endforeach()
  add_waterwall_isolated_test(waterwall.halfduplex_tcp_upload_expiry
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_splice_integration.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" false upload-expiry --workers 2)
  set_tests_properties(waterwall.halfduplex_tcp_upload_expiry PROPERTIES TIMEOUT 60)
  add_waterwall_test_labels(waterwall.halfduplex_tcp_upload_expiry "integration" "tunnels" "halfduplex")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET HalfDuplexClient AND TARGET HalfDuplexServer AND TARGET TlsClient AND TARGET TlsServer AND
   TARGET TcpListener AND TARGET TcpConnector AND TARGET UdpListener AND TARGET UdpConnector AND
   TARGET VlessClient AND TARGET VlessServer AND TARGET TcpUdpConnector)
  foreach(pair_carrier IN ITEMS kcp quic)
    if((pair_carrier STREQUAL "kcp" AND TARGET KcpClient AND TARGET KcpServer) OR
       (pair_carrier STREQUAL "quic" AND TARGET QuicClient AND TARGET QuicServer))
      foreach(pair_upload IN ITEMS tls udp)
        set(pair_case waterwall.halfduplex_pair_${pair_carrier}_${pair_upload}_upload)
        add_waterwall_isolated_test(${pair_case}
          "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/halfduplex_pair_integration.py"
          "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${pair_carrier}" "${pair_upload}")
        set_tests_properties(${pair_case} PROPERTIES TIMEOUT 75)
        add_waterwall_test_labels(${pair_case} "integration" "tunnels" "halfduplex" "${pair_carrier}")
        add_waterwall_case_resource_lock(${pair_case} halfduplex_pair)
      endforeach()
    endif()
  endforeach()
endif()

add_waterwall_integration_test(waterwall.http1_bidirectional_roundtrip http1_bidirectional_roundtrip)
add_waterwall_integration_test(waterwall.http1_bidirectional_tcp_loopback http1_bidirectional_tcp_loopback)
add_waterwall_integration_test(waterwall.http1_split_roundtrip http1_split_roundtrip)
add_waterwall_integration_test(waterwall.http1_split_tcp_loopback http1_split_tcp_loopback)
add_waterwall_integration_test(waterwall.http1_split_path_cookie_roundtrip http1_split_path_cookie_roundtrip)
add_waterwall_integration_test(waterwall.http2_bidirectional_roundtrip http2_bidirectional_roundtrip)
add_waterwall_integration_test(waterwall.http2_bidirectional_tcp_loopback http2_bidirectional_tcp_loopback)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET HttpClient AND TARGET HttpServer AND TARGET TcpListener AND TARGET TcpConnector)
  add_waterwall_probe_integration_test(waterwall.http2_upload_close_probe http2_upload_close_probe 60)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET HttpClient AND TARGET TlsClient AND TARGET TcpListener AND TARGET TcpConnector)
  add_waterwall_probe_integration_test(waterwall.http2_upload_close_tls_probe http2_upload_close_tls_probe 30)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET HttpClient AND TARGET TcpListener AND TARGET BlackHole)
  add_waterwall_isolated_test(waterwall.httpclient_close_drain_config
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpclient_config_validation_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
  set_tests_properties(waterwall.httpclient_close_drain_config PROPERTIES TIMEOUT 120)
  add_waterwall_test_labels(waterwall.httpclient_close_drain_config "integration" "http" "configuration")
  add_waterwall_case_resource_lock(waterwall.httpclient_close_drain_config httpclient_close_drain_config)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET HttpServer AND TARGET TcpListener AND TARGET BlackHole)
  add_waterwall_isolated_test(waterwall.httpserver_close_drain_config
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpserver_config_validation_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
  set_tests_properties(waterwall.httpserver_close_drain_config PROPERTIES TIMEOUT 120)
  add_waterwall_test_labels(waterwall.httpserver_close_drain_config "integration" "http" "configuration")
  add_waterwall_case_resource_lock(waterwall.httpserver_close_drain_config httpserver_close_drain_config)
endif()
add_waterwall_integration_test(waterwall.http_upgrade_h2c_bidirectional_roundtrip http_upgrade_h2c_bidirectional_roundtrip)
add_waterwall_integration_test(waterwall.http_upgrade_h2c_bidirectional_tcp_loopback http_upgrade_h2c_bidirectional_tcp_loopback)
add_waterwall_expected_failure_integration_test(
  waterwall.http2_request_validation_rejects_mismatch
  http2_request_validation_rejects_mismatch
  "HttpServer: HTTP/2 method mismatch"
)
add_waterwall_integration_test(waterwall.http_websocket_bidirectional_roundtrip http_websocket_bidirectional_roundtrip)
add_waterwall_integration_test(waterwall.http_websocket_bidirectional_tcp_loopback http_websocket_bidirectional_tcp_loopback)
add_waterwall_integration_test(waterwall.http2_websocket_bidirectional_tcp_loopback http2_websocket_bidirectional_tcp_loopback)
add_waterwall_integration_test(waterwall.http_upgrade_custom_bidirectional_roundtrip http_upgrade_custom_bidirectional_roundtrip)
add_waterwall_integration_test(waterwall.http_upgrade_custom_bidirectional_tcp_loopback http_upgrade_custom_bidirectional_tcp_loopback)
# Exercise framed transforms and limiters across real TCP sockets.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND TARGET TcpListener AND TARGET TcpConnector)
  foreach(mode IN ITEMS constant port v1 v2 protocol keepalive keepalive_client keepalive_server keepalive_client_watchdog keepalive_client_timeout
      softiplimiter_vless softiplimiter_trojan speedlimit_line speedlimit_worker speedlimit_all connectionfisher)
    if((mode MATCHES "^keepalive" AND TARGET KeepAliveClient AND TARGET KeepAliveServer)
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
        add_waterwall_case_resource_lock(waterwall.framed_${mode}_splice_${splice_mode} framed_tcp_splice)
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
# Exercise both real TCP/Mux directions with the same integrity-checked topology.
