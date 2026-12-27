# Delayed fallback branches keep a line-task reference, not the borrowed line's
# logical lifetime.  Compile each affected server into its own fixture so the
# test can intercept delayed task admission without adding a production seam.
if(LINUX AND TARGET VlessServer)
  waterwall_add_native_executable(vlessserver_fallback_finish_lifetime_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vless/vlessserver_fallback_finish_lifetime_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(vlessserver_fallback_finish_lifetime_test VlessServer)
  target_link_options(vlessserver_fallback_finish_lifetime_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=lineScheduleDelayedTask"
  )
  target_link_libraries(vlessserver_fallback_finish_lifetime_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.vlessserver_fallback_finish_lifetime_unit
    vlessserver_fallback_finish_lifetime_test
    "unit;tunnels;vlessserver;fallback;finish;lifetime;reentrant;ownership;sanitizer"
  )
endif()

if(LINUX AND TARGET TrojanServer)
  waterwall_add_native_executable(trojanserver_fallback_finish_lifetime_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/trojan/trojanserver_fallback_finish_lifetime_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(trojanserver_fallback_finish_lifetime_test TrojanServer)
  target_link_options(trojanserver_fallback_finish_lifetime_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=lineScheduleDelayedTask"
  )
  target_link_libraries(trojanserver_fallback_finish_lifetime_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.trojanserver_fallback_finish_lifetime_unit
    trojanserver_fallback_finish_lifetime_test
    "unit;tunnels;trojanserver;fallback;finish;lifetime;reentrant;ownership;sanitizer"
  )
endif()

if(TARGET TrojanClient AND UNIX AND NOT APPLE)
  foreach(mode IN ITEMS splice no_splice)
    set(trojan_test trojanclient_${mode}_test)
    waterwall_add_native_executable(${trojan_test} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/trojan/trojanclient_splice_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${trojan_test} TrojanClient)
    target_link_options(${trojan_test} PRIVATE "-Wl,--wrap=memoryAllocate")
    target_link_libraries(${trojan_test} PRIVATE ww)
    target_link_options(${trojan_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=wtimerReset" "-Wl,--wrap=getHRTimeUs")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${trojan_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${trojan_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    target_link_libraries(${trojan_test} PRIVATE ww_test_support)
    add_waterwall_unit_test(waterwall.trojanclient_${mode}_unit ${trojan_test}
      "unit;tunnels;trojan;splice;framing;lifetime")
  endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET TrojanServer)
  foreach(mode IN ITEMS splice no_splice)
    set(trojan_server_test trojanserver_${mode}_test)
    waterwall_add_native_executable(${trojan_server_test} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/trojan/trojanserver_splice_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${trojan_server_test} TrojanServer)
    target_compile_definitions(${trojan_server_test} PRIVATE TROJANSERVER_TEST_CONSTANT_HASH=1)
    target_link_libraries(${trojan_server_test} PRIVATE ww)
    target_link_options(${trojan_server_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=nodemanagerGetConfigNodeByHash"
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=memoryAllocate" "-Wl,--wrap=lineScheduleDelayedTask"
      "-Wl,--wrap=authenticationclientCanAuthenticate" "-Wl,--wrap=authenticationclientGetUserBySHA224WithProfile")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${trojan_server_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${trojan_server_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    target_link_libraries(${trojan_server_test} PRIVATE ww_test_support)
    add_waterwall_unit_test(waterwall.trojanserver_${mode}_unit ${trojan_server_test}
      "unit;tunnels;trojanserver;splice;authentication;fallback;framing;lifetime")
  endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET VlessServer)
  foreach(mode IN ITEMS splice no_splice)
    set(vless_server_test vlessserver_${mode}_test)
    waterwall_add_native_executable(${vless_server_test} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vless/vlessserver_splice_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${vless_server_test} VlessServer)
    target_link_libraries(${vless_server_test} PRIVATE ww)
    target_link_options(${vless_server_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=atomicLogRateLimiterShouldLog"
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=lineScheduleDelayedTask"
      "-Wl,--wrap=authenticationclientGetUserByUUIDWithProfile")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${vless_server_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${vless_server_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    target_link_libraries(${vless_server_test} PRIVATE ww_test_support)
    add_waterwall_unit_test(waterwall.vlessserver_${mode}_unit ${vless_server_test}
      "unit;tunnels;vlessserver;splice;authentication;fallback;framing;lifetime")
  endforeach()
endif()

if(TARGET VlessClient AND UNIX AND NOT APPLE)
  foreach(mode IN ITEMS splice no_splice)
    set(vless_test vlessclient_${mode}_test)
    waterwall_add_native_executable(${vless_test} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/vless/vlessclient_splice_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${vless_test} VlessClient)
    target_link_libraries(${vless_test} PRIVATE ww)
    target_link_options(${vless_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=wtimerReset" "-Wl,--wrap=getHRTimeUs")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${vless_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${vless_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    target_link_libraries(${vless_test} PRIVATE ww_test_support)
    add_waterwall_unit_test(waterwall.vlessclient_${mode}_unit ${vless_test}
      "unit;tunnels;vless;splice;framing;lifetime")
  endforeach()
endif()
