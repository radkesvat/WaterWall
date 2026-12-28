# The shared codec is independently useful to either VMess endpoint.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET VmessCommon)
  waterwall_add_native_executable(vmess_record_reader_test SUPPORT SOURCES
    "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmess_record_reader_test.c"
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    LIBRARIES ww VmessCommon)
  target_link_options(vmess_record_reader_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  add_waterwall_unit_test(waterwall.vmess_record_reader_unit vmess_record_reader_test
    "unit;tunnels;vmess;framing;ownership;admission")
  waterwall_add_native_executable(vmess_crypto_test SUPPORT SOURCES
    "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmess_crypto_test.c"
    LIBRARIES ww VmessCommon)
  waterwall_add_native_executable(vmess_parser_fuzz_test SUPPORT SOURCES
    "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmess_parser_fuzz_test.c"
    LIBRARIES ww VmessCommon)
  add_waterwall_unit_test(waterwall.vmess_parser_fuzz_unit vmess_parser_fuzz_test
    "unit;tunnels;vmess;parser;fuzz;security")
  add_waterwall_unit_test(waterwall.vmess_crypto_unit vmess_crypto_test
    "unit;tunnels;vmess;crypto;framing;security")
endif()

# VMess replay state has no event-loop dependency; concurrent callers exercise
# the same shared admission operation invoked by separate event workers.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET VmessServer)
  waterwall_add_native_executable(vmess_replay_test SUPPORT SOURCES
    "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmess_replay_test.c"
    "${CMAKE_SOURCE_DIR}/tunnels/VmessServer/common/replay.c"
    INCLUDES "${CMAKE_SOURCE_DIR}/tunnels/VmessServer/include"
      "${CMAKE_SOURCE_DIR}/tunnels/VmessServer/include/VmessServer"
    LIBRARIES ww FallbackReplay)
  add_waterwall_unit_test(waterwall.vmess_replay_unit vmess_replay_test
    "unit;tunnels;vmess;authentication;replay;concurrency;tsan")

  waterwall_add_native_executable(vmess_runtime_test SUPPORT SOURCES
    "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmess_runtime_test.c"
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(vmess_runtime_test VmessServer)
  target_link_options(vmess_runtime_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=gettimeofday" "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=vmessAuthIdCheck" "-Wl,--wrap=wloopPostEvent")
  target_link_libraries(vmess_runtime_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.vmess_runtime_unit vmess_runtime_test
    "unit;tunnels;vmess;authentication;framing;lifetime;reentry;ownership;concurrency;tsan")

  waterwall_add_native_executable(vmessserver_fallback_finish_lifetime_test SUPPORT SOURCES
    "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmessserver_fallback_finish_lifetime_test.c"
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(vmessserver_fallback_finish_lifetime_test VmessServer)
  target_link_options(vmessserver_fallback_finish_lifetime_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=lineScheduleDelayedTask")
  target_link_libraries(vmessserver_fallback_finish_lifetime_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.vmessserver_fallback_finish_lifetime_unit
    vmessserver_fallback_finish_lifetime_test
    "unit;tunnels;vmessserver;fallback;finish;lifetime;reentrant;ownership;sanitizer")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET VmessClient)
  foreach(kind IN ITEMS runtime config)
    set(target "vmess_client_${kind}_test")
    waterwall_add_native_executable(${target} SUPPORT SOURCES
      "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vmess/vmess_client_${kind}_test.c"
      ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${target} VmessClient)
    target_link_options(${target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    if(kind STREQUAL "runtime")
      target_link_options(${target} PRIVATE "-Wl,--wrap=wtimerReset" "-Wl,--wrap=getHRTimeUs")
    endif()
    target_link_libraries(${target} PRIVATE ww VmessCommon)
    add_waterwall_unit_test(waterwall.vmess_client_${kind}_unit ${target}
      "unit;tunnels;vmess;client;${kind};framing;lifetime;reentry;ownership")
  endforeach()
endif()
