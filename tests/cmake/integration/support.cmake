add_test(NAME waterwall.api_example_client
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/api_client_test.py")
set_tests_properties(waterwall.api_example_client PROPERTIES
  TIMEOUT 10 LABELS "test-harness;api")

add_test(NAME waterwall.api_transport_client
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/api_transport_test.py")
set_tests_properties(waterwall.api_transport_client PROPERTIES
  TIMEOUT 10 LABELS "test-harness;api")

add_test(NAME waterwall.api_admin_client
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/api_admin_test.py")
set_tests_properties(waterwall.api_admin_client PROPERTIES
  TIMEOUT 10 LABELS "test-harness;api")

if(TARGET WaterwallAccounts)
  add_test(NAME waterwall.authentication_offline
    COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/authentication_offline_test.py"
      "$<TARGET_FILE:WaterwallAccounts>")
  set_tests_properties(waterwall.authentication_offline PROPERTIES
    TIMEOUT 40 LABELS "test-harness;authentication;storage")
endif()

add_test(NAME waterwall.ci_artifacts_and_debugger
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/ci_artifacts_and_debugger_test.py")
set_tests_properties(waterwall.ci_artifacts_and_debugger PROPERTIES
  TIMEOUT 90 LABELS "test-harness;ci;release;debugger")

add_test(
  NAME waterwall.expected_failure_runner
  COMMAND
    "${BASH_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/run_waterwall_expected_failure_case_test.sh"
    "${CMAKE_CURRENT_SOURCE_DIR}/run_waterwall_expected_failure_case.sh"
)
set_tests_properties(
  waterwall.expected_failure_runner
  PROPERTIES
    TIMEOUT 10
    LABELS "test-harness;negative"
)

# The regression configures its own small project and never builds this tree.
add_test(NAME waterwall.native_runner
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/native_runner_test.py"
    --build-dir "${CMAKE_BINARY_DIR}" --cmake "${CMAKE_COMMAND}"
    --ctest "${CMAKE_CTEST_COMMAND}" --compiler "${CMAKE_C_COMPILER}")
set_tests_properties(waterwall.native_runner PROPERTIES
  TIMEOUT 120 LABELS "test-harness;build")

add_test(NAME waterwall.python_test_support
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/support/python/support_test.py"
    --build-dir "${CMAKE_BINARY_DIR}")
set_tests_properties(waterwall.python_test_support PROPERTIES
  TIMEOUT 45 LABELS "test-harness")

add_test(NAME waterwall.wireguard_cookie_relay
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/wireguard_cookie_relay_test.py")
set_tests_properties(waterwall.wireguard_cookie_relay PROPERTIES
  TIMEOUT 10 LABELS "test-harness;wireguard")

add_test(
  NAME waterwall.test_runner_edge_cases
  COMMAND
    "${BASH_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/test_runner_edge_cases_test.sh"
    "${CMAKE_CURRENT_SOURCE_DIR}/run_waterwall_case.sh"
    "${CMAKE_CURRENT_SOURCE_DIR}/run_waterwall_speedtest.sh"
    "${CMAKE_CURRENT_SOURCE_DIR}/run_waterwall_probe_case.sh"
    "${CMAKE_CURRENT_SOURCE_DIR}/run_packet_analysis_case.sh"
    "${CMAKE_CURRENT_SOURCE_DIR}/case_run_dir.lib.sh"
    "${PYTHON3_EXECUTABLE}"
)
set_tests_properties(
  waterwall.test_runner_edge_cases
  PROPERTIES
    TIMEOUT 30
    LABELS "test-harness"
)

if(LINUX AND WATERWALL_ENABLE_INTEGRATION_TEST_NETNS)
  add_test(
    NAME waterwall.network_namespace_wrapper
    COMMAND
      "${BASH_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/run_in_network_namespace_test.sh"
      "${CMAKE_CURRENT_SOURCE_DIR}/run_in_network_namespace.sh"
      "${PYTHON3_EXECUTABLE}"
  )
  set_tests_properties(
    waterwall.network_namespace_wrapper
    PROPERTIES
      TIMEOUT 30
      LABELS "test-harness;linux;netns"
  )
endif()

if(LINUX)
  add_test(
    NAME waterwall.test_lane_runner
    COMMAND
      "${BASH_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/run_test_lane_test.sh"
      "${CMAKE_CURRENT_SOURCE_DIR}/run_test_lane.sh"
  )
  set_tests_properties(
    waterwall.test_lane_runner
    PROPERTIES
      TIMEOUT 30
      LABELS "test-harness;linux"
  )
endif()

add_test(
  NAME waterwall.application_shutdown_authority_policy
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/application_shutdown_authority_policy_test.py"
)
set_tests_properties(waterwall.application_shutdown_authority_policy PROPERTIES
  TIMEOUT 30 LABELS "unit;policy;source-policy;core;lifecycle;shutdown")

add_test(
  NAME waterwall.device_reader_retire_order_policy
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/device_reader_retire_order_policy_test.py"
)
set_tests_properties(waterwall.device_reader_retire_order_policy PROPERTIES
  TIMEOUT 30 LABELS "unit;policy;source-policy;devices;lifetime;fragments")

add_test(
  NAME waterwall.tunnel_callback_dispatch_policy
  COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tunnel_callback_dispatch_policy_test.py"
)
set_tests_properties(waterwall.tunnel_callback_dispatch_policy PROPERTIES
  TIMEOUT 30 LABELS "unit;policy;source-policy;tunnels;dispatch")

add_test(
  NAME waterwall.lwip_shutdown_order_policy
  COMMAND
    "${PYTHON3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/lwip_shutdown_order_policy_test.py"
)
set_tests_properties(
  waterwall.lwip_shutdown_order_policy
  PROPERTIES
    TIMEOUT 10
    LABELS "unit;net;lwip;lifetime;shutdown;policy;source-policy"
)

add_test(
  NAME waterwall.tunnels_abort_policy_test
  COMMAND
    "${PYTHON3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tunnels_abort_policy_test.py"
)
set_tests_properties(
  waterwall.tunnels_abort_policy_test
  PROPERTIES
    TIMEOUT 120
    LABELS "unit;tunnels;policy;source-policy;abort"
)
add_test(
  NAME waterwall.tunnels_orderly_shutdown_policy_test
  COMMAND
    "${PYTHON3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tunnels_orderly_shutdown_policy_test.py"
)
set_tests_properties(
  waterwall.tunnels_orderly_shutdown_policy_test
  PROPERTIES
    TIMEOUT 120
    LABELS "unit;tunnels;policy;source-policy;shutdown"
)
add_test(
  NAME waterwall.ipmanipulator_source_policy_test
  COMMAND
    "${PYTHON3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/ipmanipulator_source_policy_test.py"
)
set_tests_properties(
  waterwall.ipmanipulator_source_policy_test
  PROPERTIES
    TIMEOUT 30
    LABELS "unit;tunnels;ipmanipulator;policy;source-policy;nonblocking"
)
add_test(
  NAME waterwall.worker_identity_source_policy_test
  COMMAND
    "${PYTHON3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/worker_identity_source_policy_test.py"
)
set_tests_properties(
  waterwall.worker_identity_source_policy_test
  PROPERTIES
    TIMEOUT 60
    LABELS "unit;worker;identity;context;policy;source-policy"
)
