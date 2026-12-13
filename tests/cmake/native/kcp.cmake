if(TARGET kcp_fec)
  waterwall_add_native_executable(kcp_fec_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/kcp/kcp_fec_test.cc)
  target_compile_features(kcp_fec_test PRIVATE cxx_std_17)
  target_include_directories(kcp_fec_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/libc)
  target_link_libraries(kcp_fec_test PRIVATE kcp_fec "$<LINK_ONLY:ww>")
  if(LINUX AND NOT ALLOCATOR_BYPASS)
    target_compile_definitions(kcp_fec_test PRIVATE WW_FEC_ALLOCATOR_TEST=1)
    target_link_options(kcp_fec_test PRIVATE "-Wl,--wrap=mi_malloc" "-Wl,--wrap=mi_free")
  endif()
  add_waterwall_unit_test(waterwall.kcp_fec_unit kcp_fec_test "unit;tunnels;fec")
endif()

if(TARGET KcpClient AND TARGET KcpServer)
  foreach(kcp_test IN ITEMS kcpclient_line_failure_test kcpserver_line_failure_test kcp_session_test)
    waterwall_add_native_executable(${kcp_test} SUPPORT SOURCES
      "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/kcp/${kcp_test}.c"
      "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/kcp/session_fixture.c"
      "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/kcp/settings_geometry_client.c"
      "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/kcp/settings_geometry_server.c")
    target_link_libraries(${kcp_test} PRIVATE KcpClient KcpServer KcpCommon ww)
    if(TARGET UdpConnector)
      target_link_libraries(${kcp_test} PRIVATE UdpConnector)
      target_compile_definitions(${kcp_test} PRIVATE WATERWALL_KCP_TEST_UDP_CONNECTOR)
    endif()
    target_link_options(${kcp_test} PRIVATE
      "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=wtimerAdd"
      "-Wl,--wrap=kcpSessionCreate" "-Wl,--wrap=ikcp_create" "-Wl,--wrap=ikcp_release"
      "-Wl,--wrap=kcpFecEncoderCreate" "-Wl,--wrap=kcpFecDecoderCreate"
      "-Wl,--wrap=kcpFecDecodePacket"
      "-Wl,--wrap=kcpFecEncoderDestroy" "-Wl,--wrap=kcpFecDecoderDestroy")
    if(kcp_test STREQUAL "kcp_session_test")
      set(kcp_registration waterwall.kcp_session_unit)
    else()
      set(kcp_registration waterwall.${kcp_test}_unit)
    endif()
    add_waterwall_unit_test(${kcp_registration} ${kcp_test}
      "unit;tunnels;kcp;failure;line;session;close" 120)
  endforeach()
endif()
