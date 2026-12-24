if(TARGET ww)
  waterwall_add_native_executable(line_user_identifier_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/line_user_identifier_test.c)
  target_link_libraries(line_user_identifier_test PRIVATE ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(line_user_identifier_test PRIVATE WW_LINE_IDENTITY_FAILURE_TEST=1)
    target_link_options(line_user_identifier_test PRIVATE "-Wl,--wrap=malloc" "-Wl,--wrap=mi_malloc")
  endif()
  add_waterwall_unit_test(waterwall.line_user_identifier_unit line_user_identifier_test "unit;net;line")

  waterwall_add_native_executable(line_state_index_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/line_state_index_test.c)
  target_link_libraries(line_state_index_test PRIVATE ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(line_state_index_test PRIVATE WW_TEST_LINE_DOMAIN_RELEASE=1)
    target_link_options(line_state_index_test PRIVATE "-Wl,--wrap=memoryFree")
  endif()
  add_waterwall_unit_test(waterwall.line_state_index_unit line_state_index_test "unit;net;line;chain")

  waterwall_add_native_executable(tunnel_bypass_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/tunnel_bypass_test.c)
  target_link_libraries(tunnel_bypass_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.tunnel_bypass_unit tunnel_bypass_test "unit;net;line;chain")

  waterwall_add_native_executable(chain_node_limit_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/chain_node_limit_test.c)
  target_link_libraries(chain_node_limit_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.chain_node_limit_unit chain_node_limit_test "unit;net;chain;configuration")

  waterwall_add_native_executable(tunnel_insert_before_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/tunnel_insert_before_test.c)
  target_link_libraries(tunnel_insert_before_test PRIVATE ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(tunnel_insert_before_test PRIVATE WW_TUNNEL_LOOKUP_WRAP_TEST=1)
    target_link_options(tunnel_insert_before_test PRIVATE "-Wl,--wrap=nodemanagerGetConfigNodeByHash")
  endif()
  add_waterwall_unit_test(waterwall.tunnel_insert_before_unit tunnel_insert_before_test "unit;net;chain;configuration")

  waterwall_add_native_executable(chain_mux_presence_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/chain_mux_presence_test.c)
  target_link_libraries(chain_mux_presence_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.chain_mux_presence_unit chain_mux_presence_test "unit;net;chain;mux")

  waterwall_add_native_executable(packet_tunnel_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/packet_tunnel_test.c)
  target_link_libraries(packet_tunnel_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.packet_tunnel_unit packet_tunnel_test "unit;net;packet-tunnel")

  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
    waterwall_add_native_executable(tunnel_dispatch_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/tunnel_dispatch_test.c)
    target_link_options(tunnel_dispatch_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    target_link_libraries(tunnel_dispatch_test PRIVATE ww)
    add_waterwall_unit_test(waterwall.tunnel_dispatch_unit tunnel_dispatch_test "unit;net;line;chain;lifetime;reentrant")

    waterwall_add_native_executable(tunnel_dispatch_model_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/tunnel_dispatch_model_test.c)
    target_link_options(tunnel_dispatch_model_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    target_link_libraries(tunnel_dispatch_model_test PRIVATE ww)
    add_waterwall_unit_test(waterwall.tunnel_dispatch_model_unit tunnel_dispatch_model_test "unit;net;line;chain;lifetime;reentrant")

    waterwall_add_native_executable(packet_affinity_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/packet_affinity_test.c)
    target_link_options(packet_affinity_test PRIVATE
      "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
      "-Wl,--wrap=abortProgramNow" "-Wl,--wrap=requestProgramShutdown"
      "-Wl,--wrap=bufferpoolGetLargeBuffer" "-Wl,--wrap=bufferpoolGetSmallBuffer"
      "-Wl,--wrap=bufferpoolGetMediumBuffer" "-Wl,--wrap=bufferpoolGetBestFit"
      "-Wl,--wrap=bufferpoolTryGetBestFit" "-Wl,--wrap=bufferpoolGetSpliceBuffer"
      "-Wl,--wrap=bufferpoolReuseBuffer" "-Wl,--wrap=sbufDestroy")
    target_link_libraries(packet_affinity_test PRIVATE ww)
    add_waterwall_unit_test(waterwall.packet_affinity_unit packet_affinity_test "unit;net;packet;affinity;lifetime")
  endif()
endif()
