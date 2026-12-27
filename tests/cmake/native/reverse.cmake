if(TARGET ReverseClient AND UNIX)
  waterwall_add_native_executable(reverseclient_owner_drain_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/reverse/reverseclient_owner_drain_test.c)
  target_compile_definitions(reverseclient_owner_drain_test PRIVATE WW_IDLE_TABLE_TEST_SEAM=1 WW_EVENT_MEMORY_TEST_SEAM=1)
  target_include_directories(reverseclient_owner_drain_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include
    ${CMAKE_SOURCE_DIR}/tunnels/Bridge/include
  )
  target_link_libraries(reverseclient_owner_drain_test PRIVATE ReverseClient ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(reverseclient_owner_drain_test PRIVATE WW_REVERSECLIENT_QUEUE_LINK_WRAP=1)
    target_link_options(reverseclient_owner_drain_test PRIVATE "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer"
      "-Wl,--wrap=wtimerAddDeadline" "-Wl,--wrap=wloopPostEvent" "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
      "-Wl,--wrap=getHRTimeUs")
  endif()
  add_waterwall_unit_test(
    waterwall.reverseclient_owner_drain_unit
    reverseclient_owner_drain_test
    "unit;tunnels;reverseclient;ownership;shutdown;tsan"
  )
endif()

if(TARGET ReverseServer)
  waterwall_add_native_executable(reverseserver_matching_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/reverse/reverseserver_matching_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include
    LIBRARIES ReverseServer ww)
  add_waterwall_unit_test(waterwall.reverseserver_matching_unit reverseserver_matching_test "unit;tunnels;reverse;worker;tsan")

  waterwall_add_native_executable(reverseserver_splice_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/reverse/reverseserver_splice_test.c)
  target_link_libraries(reverseserver_splice_test PRIVATE ReverseServer ww)
  target_include_directories(reverseserver_splice_test PRIVATE ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include)
  target_link_options(reverseserver_splice_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs")
  target_link_libraries(reverseserver_splice_test PRIVATE ww_test_support)
  add_waterwall_unit_test(waterwall.reverseserver_splice_unit reverseserver_splice_test "unit;tunnels;reverse;splice;lifetime")

  waterwall_add_native_executable(reverseserver_large_wait_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/reverse/reverseserver_large_wait_test.c)
  target_link_libraries(reverseserver_large_wait_test PRIVATE ReverseServer ww)
  target_include_directories(reverseserver_large_wait_test PRIVATE ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include)
  target_link_options(reverseserver_large_wait_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(reverseserver_large_wait_test PRIVATE ww_test_support)
  add_waterwall_unit_test(waterwall.reverseserver_large_wait_unit reverseserver_large_wait_test "unit;tunnels;reverse;buffering")
endif()
