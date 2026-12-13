if(TARGET ww)
  waterwall_add_native_executable(system_load_semantics_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/system_load_semantics_test.c)
  target_link_libraries(system_load_semantics_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.system_load_semantics_unit
    system_load_semantics_test
    "unit;system-load;failure-semantics"
  )

  waterwall_add_native_executable(wlibc_memcopy_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wlibc_memcopy_test.c)
  target_link_libraries(wlibc_memcopy_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.wlibc_memcopy_unit wlibc_memcopy_test "unit;libc;memory")

  waterwall_add_native_executable(wendian_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wendian_test.c)
  target_link_libraries(wendian_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.wendian_unit wendian_test "unit;libc;endian")

  waterwall_add_native_executable(wtime_epoch_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wtime_epoch_test.c)
  target_link_libraries(wtime_epoch_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.wtime_epoch_unit wtime_epoch_test "unit;libc;time;epoch;overflow")

  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    waterwall_add_native_executable(wtime_monotonic32_test SUPPORT
      SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wtime_narrow_clock_test.c
      DEFINITIONS WW_TEST_CLOCK_GETTIME=1 LIBRARIES ww)
    add_waterwall_unit_test(waterwall.wtime_monotonic32_unit wtime_monotonic32_test "unit;libc;time;monotonic;overflow")

    waterwall_add_native_executable(wtime_fallback32_test SUPPORT
      SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wtime_narrow_clock_test.c
      DEFINITIONS WW_TEST_CLOCK_GETTIME=0 LIBRARIES ww)
    add_waterwall_unit_test(waterwall.wtime_fallback32_unit wtime_fallback32_test "unit;libc;time;fallback;overflow")
  endif()

  waterwall_add_native_executable(json_helpers_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/json_helpers_test.c)
  target_link_libraries(json_helpers_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.json_helpers_unit json_helpers_test "unit;utils;json")

  waterwall_add_native_executable(wlibc_helpers_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wlibc_helpers_test.c)
  target_link_libraries(wlibc_helpers_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.wlibc_helpers_unit wlibc_helpers_test "unit;libc;helpers;file")

  waterwall_add_native_executable(base64_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/base64_test.c)
  target_link_libraries(base64_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.base64_unit base64_test "unit;utils;base64")

  waterwall_add_native_executable(wfrand_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wfrand_test.c)
  target_link_libraries(wfrand_test PRIVATE ww)
  if(LINUX)
    target_link_options(wfrand_test PRIVATE "-Wl,--wrap=open")
  endif()
  add_waterwall_unit_test(waterwall.wfrand_unit wfrand_test "unit;libc;random")

  waterwall_add_native_executable(wpercentgate_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wpercentgate_test.c)
  target_link_libraries(wpercentgate_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.percent_gate_unit
    wpercentgate_test
    "unit;libc;percentage-gate;noncrypto"
  )

  waterwall_add_native_executable(quiescence_gate_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/quiescence_gate_test.c)
  target_include_directories(quiescence_gate_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/base ${CMAKE_SOURCE_DIR}/ww/devices)
  target_compile_definitions(quiescence_gate_test PRIVATE QUIESCENCE_GATE_TEST_HOOKS=1)
  target_link_libraries(quiescence_gate_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.quiescence_gate_unit
    quiescence_gate_test
    "unit;base;quiescence;gate;lifetime"
  )

  waterwall_add_native_executable(wchan_close_semantics_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wchan_close_semantics_test.c
    ${CMAKE_SOURCE_DIR}/ww/base/wchan.c)
  target_compile_definitions(wchan_close_semantics_test PRIVATE WCHAN_TEST_HOOKS=1)
  target_link_libraries(wchan_close_semantics_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.wchan_close_semantics_unit
    wchan_close_semantics_test
    "unit;base;chan;lifetime;close;tsan"
  )
endif()

if(TARGET ww AND LINUX)
  # Generic deadline-aware command supervisor through the runtime library.
  waterwall_add_native_executable(wproc_deadline_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wproc_deadline_test.c)
  target_link_libraries(wproc_deadline_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.wproc_deadline_unit
    wproc_deadline_test
    "unit;base;process;deadline"
  )
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  waterwall_add_native_executable(system_memory_linux_provider_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/system_memory_linux_provider_test.c)
  target_link_libraries(system_memory_linux_provider_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.system_memory_linux_provider_unit
    system_memory_linux_provider_test
    "unit;base;system-memory;linux;cgroup;provider;tsan"
  )
endif()
