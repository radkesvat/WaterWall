if(TARGET HalfDuplexClient)
  waterwall_add_native_executable(halfduplexclient_paths_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexclient_paths_test.c)
  target_link_libraries(halfduplexclient_paths_test PRIVATE HalfDuplexClient ww)
  target_link_options(halfduplexclient_paths_test PRIVATE
    "-Wl,--wrap=nodemanagerGetConfigNodeByHash" "-Wl,--wrap=nodemanagerGetConfigNodeByName")
  add_waterwall_unit_test(waterwall.halfduplexclient_paths_unit halfduplexclient_paths_test
    "unit;tunnels;halfduplexclient;configuration;topology")

  waterwall_add_native_executable(halfduplexclient_framing_random_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexclient_framing_random_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(halfduplexclient_framing_random_test HalfDuplexClient)
  target_link_options(halfduplexclient_framing_random_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(halfduplexclient_framing_random_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.halfduplexclient_framing_random_unit
    halfduplexclient_framing_random_test
    "unit;tunnels;halfduplexclient;framing;id;random"
  )

  waterwall_add_native_executable(halfduplexclient_reentrant_close_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexclient_reentrant_close_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(halfduplexclient_reentrant_close_test HalfDuplexClient)
  target_link_options(halfduplexclient_reentrant_close_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=wtimerAddDeadline" "-Wl,--wrap=getHRTimeUs")
  target_link_libraries(halfduplexclient_reentrant_close_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.halfduplexclient_reentrant_close_unit
    halfduplexclient_reentrant_close_test
    "unit;tunnels;halfduplexclient;flow;reentrant;finish;lifetime;ownership"
  )
endif()

if(TARGET HalfDuplexServer)
  waterwall_add_native_executable(halfduplexserver_pair_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexserver_pair_test.c)
  target_link_libraries(halfduplexserver_pair_test PRIVATE HalfDuplexServer ww)
  target_link_options(halfduplexserver_pair_test PRIVATE
    "-Wl,--wrap=nodemanagerGetConfigNodeByName" "-Wl,--wrap=nodemanagerGetConfigNodeByHash")
  add_waterwall_unit_test(waterwall.halfduplexserver_pair_unit halfduplexserver_pair_test
    "unit;tunnels;halfduplexserver;configuration;topology")

  waterwall_add_native_executable(halfduplexserver_reentrant_init_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexserver_reentrant_init_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(halfduplexserver_reentrant_init_test HalfDuplexServer)
  target_compile_definitions(halfduplexserver_reentrant_init_test PRIVATE
    WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM=1
  )
  set(WATERWALL_HALFDUPLEXSERVER_REENTRANT_WRAPS
    "-Wl,--wrap=wloopDefer"
    "-Wl,--wrap=sbufAppendMerge"
    "-Wl,--wrap=bufferqueueTryPushBack"
    "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=wtimerAddDeadline"
  )
  target_link_options(halfduplexserver_reentrant_init_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS} ${WATERWALL_HALFDUPLEXSERVER_REENTRANT_WRAPS})
  target_link_libraries(halfduplexserver_reentrant_init_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.halfduplexserver_reentrant_init_unit
    halfduplexserver_reentrant_init_test
    "unit;tunnels;halfduplexserver;reentrant;init;line"
  )
endif()

# Keep ordinary HalfDuplex behavior covered when splice APIs are unavailable.

foreach(side IN ITEMS client server)
  if(side STREQUAL "client")
    set(halfduplex_node HalfDuplexClient)
    set(halfduplex_fixture ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexclient_framing_random_test.c)
  else()
    set(halfduplex_node HalfDuplexServer)
    set(halfduplex_fixture ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/halfduplex/halfduplexserver_reentrant_init_test.c)
  endif()
  if(TARGET ${halfduplex_node} AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
    set(halfduplex_test halfduplex${side}_no_splice_test)
    waterwall_add_native_executable(${halfduplex_test} SOURCES ${halfduplex_fixture} ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${halfduplex_test} ${halfduplex_node})
    target_compile_definitions(${halfduplex_test} PRIVATE WW_HAVE_SPLICE=0 WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM=1)
    target_link_options(${halfduplex_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    if(side STREQUAL "server")
      target_link_options(${halfduplex_test} PRIVATE ${WATERWALL_HALFDUPLEXSERVER_REENTRANT_WRAPS})
    endif()
    target_link_libraries(${halfduplex_test} PRIVATE ww ww_test_support)
    add_waterwall_unit_test(waterwall.halfduplex${side}_no_splice_unit ${halfduplex_test} "unit;tunnels;halfduplex;no-splice")
  endif()
endforeach()
