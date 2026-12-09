# Explicit native registrations; included in dependency order by unittests/CMakeLists.txt.
if(TARGET Ipv4StreamCodec)
  waterwall_add_native_executable(ipv4_stream_codec_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_bridges/ipv4_stream_codec_test.c)
  target_link_libraries(ipv4_stream_codec_test PRIVATE Ipv4StreamCodec ww)
  add_dependencies(waterwall_unit_tests ipv4_stream_codec_test)
  add_waterwall_unit_test(waterwall.ipv4_stream_codec_unit ipv4_stream_codec_test "unit;tunnels;ipv4;codec")
endif()

if(TARGET ReverseClient AND UNIX)
  waterwall_add_native_executable(reverseclient_owner_drain_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/reverse/reverseclient_owner_drain_test.c)
  target_compile_definitions(reverseclient_owner_drain_test PRIVATE WW_IDLE_TABLE_TEST_SEAM=1)
  target_include_directories(reverseclient_owner_drain_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include
  )
  target_link_libraries(reverseclient_owner_drain_test PRIVATE ReverseClient ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(reverseclient_owner_drain_test PRIVATE "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer")
  endif()
  add_dependencies(waterwall_unit_tests reverseclient_owner_drain_test)
  add_waterwall_unit_test(
    waterwall.reverseclient_owner_drain_unit
    reverseclient_owner_drain_test
    "unit;tunnels;reverseclient;ownership;shutdown"
  )
endif()

if(TARGET PreConnectClient AND LINUX)
  waterwall_add_native_executable(preconnectclient_refill_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/preconnect/preconnectclient_refill_test.c
    LIBRARIES PreConnectClient ww)
  target_compile_definitions(preconnectclient_refill_test PRIVATE WW_IDLE_TABLE_TEST_SEAM=1 WW_EVENT_MEMORY_TEST_SEAM=1)
  target_link_options(preconnectclient_refill_test PRIVATE
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=wtimerAddDeadline")
  add_dependencies(waterwall_unit_tests preconnectclient_refill_test)
  add_waterwall_unit_test(waterwall.preconnectclient_refill_unit preconnectclient_refill_test
    "unit;tunnels;preconnectclient;ownership;shutdown")
endif()
