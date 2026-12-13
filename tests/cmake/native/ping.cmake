if(TARGET ww)
  if(TARGET PingCommon)
    waterwall_add_native_executable(ping6_wire_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/ping/ping6_wire_test.c)
    target_link_libraries(ping6_wire_test PRIVATE PingCommon ww)
    add_waterwall_unit_test(waterwall.ping6_wire_unit ping6_wire_test "unit;ping;ping6;wire")

    waterwall_add_native_executable(ping_wire_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/ping/ping_wire_test.c)
    target_link_libraries(ping_wire_test PRIVATE PingCommon ww)
    add_waterwall_unit_test(waterwall.ping_wire_unit ping_wire_test "unit;ping;wire")

    waterwall_add_native_executable(ping_tracker_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/ping/ping_tracker_test.c
      ${CMAKE_SOURCE_DIR}/tunnels/Internals/PingCommon/src/ping_wire.c)
    target_compile_definitions(ping_tracker_test PRIVATE WW_SYNC_INIT_TEST_SEAM=1)
    target_include_directories(
      ping_tracker_test
      PRIVATE ${CMAKE_SOURCE_DIR}/tunnels/Internals/PingCommon/include
    )
    target_link_libraries(ping_tracker_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.ping_tracker_unit
      ping_tracker_test
      "unit;ping;tracker;synchronization;failure;tsan"
    )

    if(TARGET PingClient AND TARGET PingServer)
      waterwall_add_native_executable(ping_flow_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/ping/ping_flow_test.c
        ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_budget.c
        ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_queue.c
        ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_stream.c)
      target_link_options(
        ping_flow_test
        PRIVATE
          "-Wl,--wrap=sbufDuplicateByPool"
          "-Wl,--wrap=abortProgramNow"
          "-Wl,--wrap=requestProgramShutdown"
          "-Wl,--wrap=bufferpoolGetLargeBuffer"
          "-Wl,--wrap=bufferpoolTryGetBestFit"
          "-Wl,--wrap=bufferpoolGetBestFit"
          "-Wl,--wrap=bufferpoolGetSpliceBuffer"
          "-Wl,--wrap=bufferpoolGetMediumBuffer"
          "-Wl,--wrap=bufferpoolGetSmallBuffer"
          "-Wl,--wrap=bufferpoolReuseBuffer"
          "-Wl,--wrap=sbufDestroy"
      )
      target_link_libraries(ping_flow_test PRIVATE PingClient PingServer PingCommon ww)
      if(TARGET IpOverrider)
        target_link_libraries(ping_flow_test PRIVATE IpOverrider)
        target_compile_definitions(ping_flow_test PRIVATE PING_IPOVERRIDER_FIXTURE=1)
      endif()
      target_link_libraries(ping_flow_test PRIVATE ww_test_support)
      add_waterwall_unit_test(
        waterwall.ping_flow_unit
        ping_flow_test
        "unit;ping;flow;packet;direction;affinity;lifetime"
      )
    endif()

    if(TARGET Ping6Client AND TARGET Ping6Server)
      waterwall_add_native_executable(ping6_flow_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/ping/ping6_flow_test.c
        ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_budget.c
        ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_queue.c
        ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_stream.c)
      target_link_options(
        ping6_flow_test
        PRIVATE
          "-Wl,--wrap=sbufDuplicateByPool"
          "-Wl,--wrap=abortProgramNow"
          "-Wl,--wrap=requestProgramShutdown"
          "-Wl,--wrap=bufferpoolGetLargeBuffer"
          "-Wl,--wrap=bufferpoolTryGetBestFit"
          "-Wl,--wrap=bufferpoolGetBestFit"
          "-Wl,--wrap=bufferpoolGetSpliceBuffer"
          "-Wl,--wrap=bufferpoolGetMediumBuffer"
          "-Wl,--wrap=bufferpoolGetSmallBuffer"
          "-Wl,--wrap=bufferpoolReuseBuffer"
          "-Wl,--wrap=sbufDestroy"
      )
      target_link_libraries(ping6_flow_test PRIVATE Ping6Client Ping6Server PingCommon ww)
      if(TARGET IpOverrider)
        target_link_libraries(ping6_flow_test PRIVATE IpOverrider)
        target_compile_definitions(ping6_flow_test PRIVATE PING_IPOVERRIDER_FIXTURE=1)
      endif()
      target_link_libraries(ping6_flow_test PRIVATE ww_test_support)
      add_waterwall_unit_test(
        waterwall.ping6_flow_unit
        ping6_flow_test
        "unit;ping;ping6;flow;packet;direction;affinity;lifetime"
      )
    endif()
  endif()
endif()
