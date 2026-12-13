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
