add_waterwall_integration_test(waterwall.shutdown_production_sequence shutdown_production_sequence)
set_tests_properties(waterwall.shutdown_production_sequence PROPERTIES
  ENVIRONMENT "WATERWALL_TEST_REQUIRE_NATURAL_EXIT=1")
add_waterwall_test_labels(waterwall.shutdown_production_sequence "tsan")

add_waterwall_integration_test(waterwall.config_variables_roundtrip config_variables_roundtrip)

if(LINUX AND NOT CMAKE_CROSSCOMPILING AND TARGET TcpListener AND TARGET Template
   AND TARGET BlackHole AND TARGET TcpConnector)
  add_waterwall_isolated_test(waterwall.configured_paths
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/l4_payload_topology_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" configured-paths)
  set_tests_properties(waterwall.configured_paths PROPERTIES TIMEOUT 60)
  add_waterwall_test_labels(waterwall.configured_paths "integration" "core" "startup" "configuration")
endif()

add_test(
  NAME waterwall.restricted_config_input
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/restricted_config_input_test.py" "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
)
set_tests_properties(waterwall.restricted_config_input PROPERTIES
  TIMEOUT 120 LABELS "integration;core;startup;configuration;security")
add_test(
  NAME waterwall.core_json_input
  COMMAND
    "${PYTHON3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/core_json_input_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>"
)
# Allow sequential packed startups; each child still has a 10-second timeout.
set_tests_properties(
  waterwall.core_json_input
  PROPERTIES
    TIMEOUT 120
    LABELS "integration;core;startup;configuration"
)
