if(LINUX AND TARGET Socks5Server)
  waterwall_add_native_executable(socks5server_control_input_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5server_control_input_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_include_directories(socks5server_control_input_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/TcpUdpListener/include
    ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include
    ${CMAKE_SOURCE_DIR}/tunnels/AuthenticationClient/include)
  target_link_options(socks5server_control_input_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=atomicLogRateLimiterShouldLog"
    "-Wl,--wrap=authenticationclientCanAuthenticate" "-Wl,--wrap=authenticationclientGetUserByPasswordWithResult"
    "-Wl,--wrap=authenticationclientUserCanStartSession")
  target_link_libraries(socks5server_control_input_test PRIVATE Socks5Server ww ww_test_support)
  add_waterwall_unit_test(waterwall.socks5server_control_input_unit socks5server_control_input_test "unit;tunnels;socks5server;reentrant;input")
endif()

if(TARGET SocksAddress)
  waterwall_add_native_executable(socks_address_codec_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks_address_codec_test.c)
  target_link_libraries(socks_address_codec_test PRIVATE SocksAddress)
  add_waterwall_unit_test(waterwall.socks_address_codec_unit socks_address_codec_test "unit;socks;trojan;codec")
endif()

if(LINUX AND TARGET Socks5Server)
  waterwall_add_native_executable(socks5server_resources_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5server_resources_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(socks5server_resources_test Socks5Server)
  target_link_options(socks5server_resources_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=memoryAllocate" "-Wl,--wrap=memoryCalloc" "-Wl,--wrap=memoryReAllocate")
  target_link_libraries(socks5server_resources_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(waterwall.socks5server_resources_unit socks5server_resources_test "unit;socks5server;allocation;ownership")
endif()

if(LINUX AND TARGET Socks5Server)
  waterwall_add_native_executable(socks5server_udp_identity_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5server_udp_identity_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(socks5server_udp_identity_test Socks5Server)
  target_compile_definitions(socks5server_udp_identity_test PRIVATE SOCKS5SERVER_TEST_CONSTANT_HASH=1)
  target_link_options(socks5server_udp_identity_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(socks5server_udp_identity_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(waterwall.socks5server_udp_identity_unit socks5server_udp_identity_test "unit;socks5server;udp;collision;ownership;reentrant")
endif()

if(LINUX AND TARGET Socks5Client)
  waterwall_add_native_executable(socks5client_reply_input_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5client_reply_input_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(socks5client_reply_input_test Socks5Client)
  target_link_options(socks5client_reply_input_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(socks5client_reply_input_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(waterwall.socks5client_reply_input_unit socks5client_reply_input_test "unit;socks5client;reentrant;input;ownership")
endif()

if(LINUX AND TARGET Socks5Client)
  waterwall_add_native_executable(socks5client_resources_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5client_resources_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(socks5client_resources_test Socks5Client)
  target_link_options(socks5client_resources_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=memoryAllocate" "-Wl,--wrap=memoryReAllocate")
  target_link_libraries(socks5client_resources_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(waterwall.socks5client_resources_unit socks5client_resources_test "unit;socks5client;allocation;ownership")
endif()

if(LINUX)
  foreach(socks_side Client Server)
    if(TARGET Socks5${socks_side})
      string(TOLOWER "${socks_side}" socks_lower)
      set(socks_est_target "socks5${socks_lower}_est_flow_test")
      waterwall_add_native_executable(${socks_est_target} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks_est_flow_test.c)
      if(socks_side STREQUAL "Server")
        target_compile_definitions(${socks_est_target} PRIVATE SOCKS_EST_SERVER=1)
        target_include_directories(${socks_est_target} PRIVATE
          ${CMAKE_SOURCE_DIR}/tunnels/TcpUdpListener/include
          ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include)
      else()
        target_link_options(${socks_est_target} PRIVATE "-Wl,--wrap=getHRTimeUs")
      endif()
      target_link_options(${socks_est_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
      target_link_libraries(${socks_est_target} PRIVATE Socks5${socks_side} ww ww_test_support)
      add_waterwall_unit_test(waterwall.socks5${socks_lower}_est_flow_unit ${socks_est_target} "unit;tunnels;socks;flow;lifetime")
    endif()
  endforeach()
endif()

# Client loss during a queued UDP response drains the association. Check
# exact remote ownership and independent sibling loss during that drain.
if(TARGET Socks5Server)
  waterwall_add_native_executable(socks5server_udp_close_reentrant_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5server_udp_close_reentrant_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(socks5server_udp_close_reentrant_test Socks5Server)
  target_link_options(socks5server_udp_close_reentrant_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(socks5server_udp_close_reentrant_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.socks5server_udp_close_reentrant_unit
    socks5server_udp_close_reentrant_test
    "unit;tunnels;socks5server;udp;reentrant;finish;lifetime;ownership;payload;tsan"
  )

  waterwall_add_native_executable(socks5server_dynamic_provider_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/socks/socks5server_dynamic_provider_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(socks5server_dynamic_provider_test Socks5Server)
  target_link_options(socks5server_dynamic_provider_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs")
  target_link_libraries(socks5server_dynamic_provider_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.socks5server_dynamic_provider_unit
    socks5server_dynamic_provider_test
    "unit;tunnels;socks5server;udp;dynamic;provider;worker;tsan"
  )
endif()
