# Category-B orderly-shutdown failure injection. One executable per tunnel so
# that only one tunnel's structure.h is ever visible in a translation unit.
# Direct public-wtimer callers wrap wtimerAdd. Scheduler-backed delayed callers
# exercise admission closure; timer allocation failure is fatal.

foreach(orderly_case IN ITEMS
    "TesterClient|testerclient_orderly_shutdown_test|testerclient|OFF|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tester/testerclient_orderly_shutdown_test.c"
    "SpeedTestClient|speedtestclient_orderly_shutdown_test|speedtestclient|OFF|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/speedtest/speedtestclient_orderly_shutdown_test.c"
    "TesterServer|testerserver_orderly_shutdown_test|testerserver|OFF|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tester/testerserver_orderly_shutdown_test.c"
    "PacketsToStream|packetstostream_orderly_shutdown_test|packetstostream|ON|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_bridges/packetstostream_orderly_shutdown_test.c"
    "PacketGenerator|packetgenerator_orderly_shutdown_test|packetgenerator|ON|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_io/packetgenerator_orderly_shutdown_test.c"
    "AuthenticationClient|authenticationclient_orderly_shutdown_test|authenticationclient|ON|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationclient_orderly_shutdown_test.c"
    "KeepAliveClient|keepaliveclient_orderly_shutdown_test|keepaliveclient|ON|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/keepalive/keepaliveclient_orderly_shutdown_test.c"
    "UserController|usercontroller_orderly_shutdown_test|usercontroller|ON|${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/usercontroller/usercontroller_orderly_shutdown_test.c"
  )
  string(REPLACE "|" ";" orderly_fields "${orderly_case}")
  list(GET orderly_fields 0 orderly_tunnel)
  list(GET orderly_fields 1 orderly_test)
  list(GET orderly_fields 2 orderly_label)
  list(GET orderly_fields 3 orderly_wraps_timer)
  list(GET orderly_fields 4 orderly_source)

  if(TARGET ${orderly_tunnel})
    waterwall_add_native_executable(${orderly_test} SOURCES "${orderly_source}"
      ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${orderly_test} ${orderly_tunnel})
    target_link_options(${orderly_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    if(orderly_wraps_timer)
      target_link_options(${orderly_test} PRIVATE "-Wl,--wrap=wtimerAdd")
    endif()
    if(orderly_tunnel STREQUAL "AuthenticationClient")
      target_link_options(${orderly_test} PRIVATE "-Wl,--wrap=wtimerAddDeadline")
    endif()
    set(orderly_labels "unit;tunnels;${orderly_label};failure;shutdown")
    if(orderly_tunnel STREQUAL "PacketsToStream" OR orderly_tunnel STREQUAL "PacketGenerator")
      list(APPEND orderly_labels tsan)
      target_link_options(${orderly_test} PRIVATE "-Wl,--wrap=wtimerReset")
    endif()
    if(orderly_tunnel STREQUAL "PacketsToStream")
      target_link_options(${orderly_test} PRIVATE
        "-Wl,--wrap=getHRTimeUs"
        "-Wl,--wrap=lineScheduleTask"
        "-Wl,--wrap=wtimerAddDeadline"
      )
    endif()
    if(orderly_tunnel STREQUAL "SpeedTestClient")
      list(APPEND orderly_labels concurrency tsan)
      target_link_options(${orderly_test} PRIVATE
        "-Wl,--wrap=memoryAllocate"
        "-Wl,--wrap=memoryFree"
        "-Wl,--wrap=lineScheduleTask"
        "-Wl,--wrap=lineScheduleDelayedTask"
      )
    endif()
    if(orderly_tunnel STREQUAL "TesterServer")
      target_link_options(${orderly_test} PRIVATE
        "-Wl,--wrap=lineScheduleTask"
        "-Wl,--wrap=lineScheduleDelayedTask"
      )
    endif()
    if(orderly_tunnel STREQUAL "TesterClient")
      target_sources(${orderly_test} PRIVATE
        ${CMAKE_SOURCE_DIR}/tunnels/TesterClient/instance/start.c
      )
      target_compile_definitions(${orderly_test} PRIVATE WW_TESTERCLIENT_START_TEST_SEAM=1)
      target_link_options(${orderly_test} PRIVATE
        "-Wl,--wrap=lineScheduleTask"
        "-Wl,--wrap=lineScheduleDelayedTask"
      )
    endif()
    target_link_libraries(${orderly_test} PRIVATE ww ww_test_support)
    add_waterwall_unit_test(
      waterwall.${orderly_test}_unit
      ${orderly_test}
      "${orderly_labels}"
    )
  endif()
endforeach()

if(TARGET SpeedTestServer)
  waterwall_add_native_executable(speedtestserver_schedule_rejection_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/speedtest/speedtestserver_schedule_rejection_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(speedtestserver_schedule_rejection_test SpeedTestServer)
  target_link_options(speedtestserver_schedule_rejection_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=lineScheduleTask"
    "-Wl,--wrap=lineScheduleDelayedTask"
  )
  target_link_libraries(speedtestserver_schedule_rejection_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.speedtestserver_schedule_rejection_unit
    speedtestserver_schedule_rejection_test
    "unit;tunnels;speedtestserver;scheduling;reentrant;lifetime;ownership"
  )
endif()
