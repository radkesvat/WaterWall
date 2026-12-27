if(TARGET ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET TcpListener)
    waterwall_add_native_executable(tcplistener_mux_buffers_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcp/tcplistener_mux_buffers_test.c)
    target_link_libraries(tcplistener_mux_buffers_test PRIVATE TcpListener ww)
    target_link_options(tcplistener_mux_buffers_test PRIVATE "-Wl,--wrap=socketacceptorUpdateBufferOptions")
    add_waterwall_unit_test(waterwall.tcplistener_mux_buffers_unit tcplistener_mux_buffers_test "unit;net;tcp;mux")
  endif()

  if(TARGET TcpConnector)
    waterwall_add_native_executable(tcpconnector_mux_buffers_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcp/tcpconnector_mux_buffers_test.c)
    target_link_libraries(tcpconnector_mux_buffers_test PRIVATE TcpConnector ww)
    if(LINUX)
      target_link_options(tcpconnector_mux_buffers_test PRIVATE "-Wl,--wrap=fastRand32" "-Wl,--wrap=fastRand64")
      target_compile_definitions(tcpconnector_mux_buffers_test PRIVATE TCP_CONNECTOR_TEST_RANDOM_WRAP=1)
    endif()
    add_waterwall_unit_test(waterwall.tcpconnector_mux_buffers_unit tcpconnector_mux_buffers_test "unit;net;tcp;mux")
  endif()
endif()

if(LINUX AND TARGET TcpAdapterCommon)
  waterwall_add_native_executable(tcp_write_queue_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcp/tcp_write_queue_test.c
    LIBRARIES TcpAdapterCommon ww)
  target_link_options(tcp_write_queue_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=connect" "-Wl,--wrap=getpeername" "-Wl,--wrap=send")
  add_waterwall_unit_test(waterwall.tcp_write_queue_unit tcp_write_queue_test
    "unit;tunnels;tcp;buffers;splice;lifetime")
endif()

if(LINUX)
  foreach(tcp_side Listener Connector)
    if(TARGET Tcp${tcp_side})
      string(TOLOWER "${tcp_side}" tcp_side_lower)
      set(tcp_pause_target "tcp${tcp_side_lower}_pause_close_test")
      waterwall_add_native_executable(${tcp_pause_target}
        SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcp/tcp_adapter_pause_close_test.c)
      if(tcp_side STREQUAL "Listener")
        target_compile_definitions(${tcp_pause_target} PRIVATE TCP_PAUSE_TEST_LISTENER=1)
        target_link_options(${tcp_pause_target} PRIVATE "-Wl,--wrap=socketacceptresultDestroy" "-Wl,--wrap=wioRead")
        if(TARGET MuxClient)
          target_compile_definitions(${tcp_pause_target} PRIVATE TCP_PAUSE_TEST_MUX=1)
          target_link_libraries(${tcp_pause_target} PRIVATE MuxClient MuxCommon)
        endif()
        if(TARGET TcpConnector)
          target_compile_definitions(${tcp_pause_target} PRIVATE TCP_PAUSE_TEST_DIRECT=1)
          target_link_options(${tcp_pause_target} PRIVATE "-Wl,--wrap=lineResolveDomainServiceAsync"
            "-Wl,--wrap=socket" "-Wl,--wrap=connect" "-Wl,--wrap=getpeername")
          target_link_libraries(${tcp_pause_target} PRIVATE TcpConnector)
        endif()
      else()
        target_link_options(${tcp_pause_target} PRIVATE "-Wl,--wrap=lineResolveDomainServiceAsync" "-Wl,--wrap=socket"
          "-Wl,--wrap=tcpSocketPeerHasWriteShutdown")
      endif()
      target_link_options(${tcp_pause_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
        "-Wl,--wrap=send" "-Wl,--wrap=recv" "-Wl,--wrap=shutdown" "-Wl,--wrap=wtimerAdd" "-Wl,--wrap=wioAdd"
        "-Wl,--wrap=getHRTimeUs")
      target_link_libraries(${tcp_pause_target} PRIVATE Tcp${tcp_side} ww ww_test_support)
      add_waterwall_unit_test(
        waterwall.tcp${tcp_side_lower}_pause_close_unit
        ${tcp_pause_target}
        "unit;tunnels;tcp;pause;splice;lifetime"
      )
      waterwall_register_native_test(waterwall.tcp${tcp_side_lower}_ordered_eof_unit
        ${tcp_pause_target} "unit;tunnels;tcp;pause;ordered-eof;lifetime"
        ARGUMENTS --ordered-eof AGGREGATE waterwall_unit_tests)
      if(WATERWALL_ENABLE_INTEGRATION_TEST_NETNS AND NOT CMAKE_CROSSCOMPILING)
        set(tcp_close_case waterwall.tcp${tcp_side_lower}_paused_eof)
        set(tcp_close_fixture tcp${tcp_side_lower}_close_executable)
        add_waterwall_isolated_test(${tcp_close_case} "$<TARGET_FILE:${tcp_pause_target}>" --loopback)
        set_tests_properties(${tcp_close_case} PROPERTIES TIMEOUT 45 FIXTURES_REQUIRED ${tcp_close_fixture})
        set_tests_properties(waterwall.tcp${tcp_side_lower}_pause_close_unit PROPERTIES FIXTURES_SETUP ${tcp_close_fixture})
        add_waterwall_test_labels(${tcp_close_case} "unit" "integration" "tunnels" "tcp" "pause")
      endif()
    endif()
  endforeach()
endif()

if(LINUX AND TARGET TcpUdpListener AND TARGET TcpUdpConnector)
  waterwall_add_native_executable(tcp_close_linger_settings_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcp/tcp_close_linger_settings_test.c
    LIBRARIES TcpUdpListener TcpUdpConnector ww)
  target_link_options(tcp_close_linger_settings_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  add_waterwall_unit_test(waterwall.tcp_close_linger_settings_unit tcp_close_linger_settings_test
    "unit;tunnels;tcp;configuration;close")
endif()

if(TARGET TcpUdpConnector AND TARGET TcpConnector AND TARGET UdpConnector)
  waterwall_add_native_executable(tcpudpconnector_selection_failure_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcpudp/tcpudpconnector_selection_failure_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(tcpudpconnector_selection_failure_test TcpUdpConnector)
  target_link_options(tcpudpconnector_selection_failure_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(tcpudpconnector_selection_failure_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.tcpudpconnector_selection_failure_unit
    tcpudpconnector_selection_failure_test
    "unit;tunnels;tcpudpconnector;failure;line"
  )
endif()
