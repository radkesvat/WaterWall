if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET PreConnectClient AND TARGET PreConnectServer AND TARGET TcpListener AND TARGET TcpConnector)
  add_waterwall_probe_integration_test(waterwall.preconnect_probe preconnect_probe 60)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET PreConnectClient AND TARGET TcpListener AND TARGET TcpConnector)
  set(preconnect_config_modes "")
  if(TARGET TcpUdpConnector)
    list(APPEND preconnect_config_modes --tcp-udp-connector)
  endif()
  if(TARGET HeaderClient)
    list(APPEND preconnect_config_modes --header-client)
  endif()
  if(TARGET Router)
    list(APPEND preconnect_config_modes --router)
  endif()
  if(TARGET ConnectionToPackets AND TARGET PacketsToConnection)
    list(APPEND preconnect_config_modes --ctp)
  endif()
  add_waterwall_isolated_test(waterwall.preconnect_config
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/preconnect_config_validation_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" ${preconnect_config_modes})
  set_tests_properties(waterwall.preconnect_config PROPERTIES TIMEOUT 120)
  add_waterwall_test_labels(waterwall.preconnect_config "integration" "tunnels" "configuration")
  add_waterwall_case_resource_lock(waterwall.preconnect_config preconnect_config)
endif()
