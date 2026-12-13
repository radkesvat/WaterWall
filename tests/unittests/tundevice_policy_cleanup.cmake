# Registers waterwall.tundevice_policy_cleanup_unit: the real policy-cleanup
# fixture and ww retain their explicit platform registration and isolated runner.
include("${CMAKE_CURRENT_LIST_DIR}/../cmake/TestHelpers.cmake")
waterwall_add_native_executable(tundevice_policy_cleanup_test SUPPORT EXCLUDE_FROM_ALL SOURCES "${PROJECT_SOURCE_DIR}/tests/unittests/devices/tundevice_policy_cleanup_test.c")
target_include_directories(tundevice_policy_cleanup_test PRIVATE
  "${PROJECT_SOURCE_DIR}/tunnels/TunDevice/include/TunDevice")
target_link_libraries(tundevice_policy_cleanup_test PRIVATE ww)
set_target_properties(tundevice_policy_cleanup_test PROPERTIES DISABLE_PRECOMPILE_HEADERS ON UNITY_BUILD OFF)
waterwall_register_native_test(waterwall.tundevice_policy_cleanup_unit tundevice_policy_cleanup_test
  "unit;tunnels;windows;shutdown" TIMEOUT 30 SOURCE_DIR "${PROJECT_SOURCE_DIR}")
waterwall_register_platform_native_unit(waterwall.tundevice_policy_cleanup_unit tundevice_policy_cleanup_test
  "unit;tunnels;windows;shutdown")
