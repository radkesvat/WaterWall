cmake_minimum_required(VERSION 3.20)
project(WaterWallNativeRunnerFixture C)
include(CTest)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/TestHelpers.cmake")
find_program(BASH_EXECUTABLE bash REQUIRED)
add_executable(runner_fixture fixture.c)
target_compile_definitions(runner_fixture PRIVATE
  FIXTURE_CONFIG="$<CONFIG>" FIXTURE_VALUE="${FIXTURE_VALUE}"
  FIXTURE_ACTIVE_FILE="${CMAKE_BINARY_DIR}/child-active")
# Every auto-build checks that no cooperating runner is executing this target.
add_custom_target(build_guard
  COMMAND "${CMAKE_COMMAND}" "-DACTIVE_FILE=${CMAKE_BINARY_DIR}/child-active" -P "${CMAKE_CURRENT_SOURCE_DIR}/build_guard.cmake")
add_dependencies(runner_fixture build_guard)
add_custom_target(build_failure COMMAND "${CMAKE_COMMAND}" -E false)
add_custom_target(build_timeout COMMAND "${CMAKE_COMMAND}" -E sleep 3)
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/executable-$<CONFIG>.txt" CONTENT "$<TARGET_FILE:runner_fixture>")
# Exercise the same cold-start registrations as ordinary tests, the optional
# kernel fixture and host tools that require a successful build first.
waterwall_register_native_test(fixture_pass runner_fixture "fixture" ARGUMENTS pass ctest)
waterwall_register_native_test(fixture_skip runner_fixture "fixture" SKIP_CODE 77 ARGUMENTS skip ctest)
waterwall_register_native_test(fixture_fail runner_fixture "fixture" SKIP_CODE 77 ARGUMENTS fail ctest)
waterwall_register_native_test(fixture_build_failure build_failure "fixture"
  EXECUTABLE "${CMAKE_COMMAND}" ARGUMENTS -E true)
