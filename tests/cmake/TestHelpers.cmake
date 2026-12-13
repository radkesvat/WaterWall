# Shared registration mechanics. Source roots are captured here, independent of
# the directory that includes a fragment or calls a function. Specialized seams,
# source substitutions, wrappers, variants and verdicts remain in registrations.
include_guard(GLOBAL)
get_filename_component(WATERWALL_TEST_SOURCE_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
set(WATERWALL_UNIT_SOURCE_ROOT "${WATERWALL_TEST_SOURCE_ROOT}/unittests")
set(WATERWALL_TEST_SUPPORT_ROOT "${WATERWALL_TEST_SOURCE_ROOT}/support")
set(WATERWALL_UNIT_TEST_RUNNER "${WATERWALL_UNIT_SOURCE_ROOT}/run_unit_test.cmake")

# Attach a target once to the selected aggregate, including existing targets.
function(waterwall_native_aggregate target_name aggregate)
  if(NOT TARGET ${target_name} OR NOT TARGET ${aggregate})
    message(FATAL_ERROR "Missing native target/aggregate: ${target_name}/${aggregate}")
  endif()
  get_target_property(members ${aggregate} MANUALLY_ADDED_DEPENDENCIES)
  if(NOT target_name IN_LIST members)
    add_dependencies(${aggregate} ${target_name})
  endif()
endfunction()

# Ordinary creation only: keep exceptional link options and properties beside
# their targets. Support linkage is opt-in so standalone link probes stay pure.
function(waterwall_add_native_executable target_name)
  cmake_parse_arguments(TEST "EXCLUDE_FROM_ALL;SUPPORT" "" "SOURCES;INCLUDES;LIBRARIES;DEFINITIONS" ${ARGN})
  if(TEST_UNPARSED_ARGUMENTS OR NOT TEST_SOURCES)
    message(FATAL_ERROR "Invalid native executable arguments: ${target_name}")
  endif()
  if(TEST_EXCLUDE_FROM_ALL)
    add_executable(${target_name} EXCLUDE_FROM_ALL ${TEST_SOURCES})
  else()
    add_executable(${target_name} ${TEST_SOURCES})
  endif()
  if(TEST_INCLUDES)
    target_include_directories(${target_name} PRIVATE ${TEST_INCLUDES})
  endif()
  if(TEST_LIBRARIES)
    target_link_libraries(${target_name} PRIVATE ${TEST_LIBRARIES})
  endif()
  if(TEST_DEFINITIONS)
    target_compile_definitions(${target_name} PRIVATE ${TEST_DEFINITIONS})
  endif()
  if(TEST_SUPPORT)
    target_link_libraries(${target_name} PRIVATE ww_test_support)
  endif()
endfunction()

# Build the selected target under the runner's lock. An explicit EXECUTABLE
# runs a host tool against that target, for example nm via a CMake script.
function(waterwall_register_native_test test_name target_name labels)
  cmake_parse_arguments(TEST "NETWORK_NAMESPACE"
    "TIMEOUT;AGGREGATE;SOURCE_DIR;BUILD_TIMEOUT;EXECUTABLE;SKIP_CODE" "ARGUMENTS" ${ARGN})
  if(TEST_UNPARSED_ARGUMENTS OR TEST_KEYWORDS_MISSING_VALUES)
    message(FATAL_ERROR "Invalid native registration arguments: ${test_name}")
  endif()
  if(NOT TEST_SOURCE_DIR)
    set(TEST_SOURCE_DIR "${CMAKE_SOURCE_DIR}")
  endif()
  if(NOT TEST_TIMEOUT)
    set(TEST_TIMEOUT 120)
  endif()
  set(runner_args)
  if(TEST_BUILD_TIMEOUT)
    list(APPEND runner_args "-DUNIT_TEST_BUILD_TIMEOUT=${TEST_BUILD_TIMEOUT}")
  else()
    set(TEST_BUILD_TIMEOUT 60)
  endif()
  if(TEST_NETWORK_NAMESPACE)
    list(APPEND runner_args
      "-DUNIT_TEST_NETWORK_NAMESPACE_WRAPPER=${WATERWALL_TEST_SOURCE_ROOT}/run_in_network_namespace.sh"
      "-DUNIT_TEST_BASH=${BASH_EXECUTABLE}")
  endif()
  if(NOT TEST_EXECUTABLE)
    # CTest 4.5+ treats TARGET_FILE as a prerequisite. Separate path components
    # let the runner start even when it still has to build the executable.
    set(TEST_EXECUTABLE "$<TARGET_FILE_DIR:${target_name}>/$<TARGET_FILE_NAME:${target_name}>")
    if(CMAKE_CROSSCOMPILING)
      set(test_emulator "$<TARGET_PROPERTY:${target_name},CROSSCOMPILING_EMULATOR>")
    endif()
  endif()
  if(DEFINED TEST_ARGUMENTS)
    # Keep the entire argument list in a single -D assignment.
    string(REPLACE ";" "\\;" arguments "${TEST_ARGUMENTS}")
    list(APPEND runner_args "-DUNIT_TEST_ARGUMENTS=${arguments}")
  endif()
  set(runner "${CMAKE_COMMAND}")
  if(DEFINED TEST_SKIP_CODE)
    list(PREPEND runner "${BASH_EXECUTABLE}" "${WATERWALL_UNIT_SOURCE_ROOT}/run_unit_with_skip.sh")
    list(APPEND runner_args "-DUNIT_TEST_SKIP_CODE=${TEST_SKIP_CODE}")
  endif()
  # Reserve 30 seconds for the cooperative lock and five more for cleanup.
  math(EXPR outer_timeout "${TEST_TIMEOUT} + ${TEST_BUILD_TIMEOUT} + 35")
  add_test(NAME ${test_name} COMMAND ${runner}
    "-DUNIT_TEST_TARGET=${target_name}"
    "-DUNIT_TEST_CONFIG=$<CONFIG>"
    "-DUNIT_TEST_EXECUTABLE=${TEST_EXECUTABLE}"
    "-DUNIT_TEST_EMULATOR=${test_emulator}"
    "-DUNIT_TEST_BUILD_DIR=${CMAKE_BINARY_DIR}"
    "-DUNIT_TEST_NAME=${test_name}"
    "-DUNIT_TEST_SOURCE_DIR=${TEST_SOURCE_DIR}"
    "-DUNIT_TEST_FIXTURE_DIR=${WATERWALL_UNIT_SOURCE_ROOT}/fixtures"
    "-DUNIT_TEST_TIMEOUT=${TEST_TIMEOUT}"
    ${runner_args}
    -P "${WATERWALL_UNIT_TEST_RUNNER}")
  set_tests_properties(${test_name} PROPERTIES TIMEOUT "${outer_timeout}"
    LABELS "${labels}" RESOURCE_LOCK waterwall_unit_test_build)
  if(DEFINED TEST_SKIP_CODE)
    set_tests_properties(${test_name} PROPERTIES SKIP_RETURN_CODE "${TEST_SKIP_CODE}")
  endif()
  if(TEST_AGGREGATE)
    waterwall_native_aggregate(${target_name} ${TEST_AGGREGATE})
  endif()
  # The same registration label selects the sanitizer build and CTest run.
  if(TARGET waterwall_tsan_tests AND "tsan" IN_LIST labels)
    waterwall_native_aggregate(${target_name} waterwall_tsan_tests)
  endif()
endfunction()

# Preserve the Linux registration's established positional call interface.
function(add_waterwall_unit_test test_name target_name labels)
  set(execution_timeout 120)
  if(ARGC GREATER 3)
    set(execution_timeout "${ARGV3}")
  endif()
  waterwall_register_native_test(${test_name} ${target_name} "${labels}"
    TIMEOUT ${execution_timeout} AGGREGATE waterwall_unit_tests)
endfunction()
