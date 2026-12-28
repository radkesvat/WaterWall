waterwall_add_native_executable(bound_udp_socket_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/bound_udp_socket_test.c
  ${WATERWALL_LINE_FAILURE_WW_SOURCES})
target_link_options(bound_udp_socket_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
if(LINUX)
  target_link_options(bound_udp_socket_test PRIVATE "-Wl,--wrap=setsockopt")
endif()
target_link_libraries(bound_udp_socket_test PRIVATE ww ww_test_support)
add_waterwall_unit_test(
  waterwall.bound_udp_socket_unit
  bound_udp_socket_test
  "unit;net;udp;socket;bound;ephemeral"
)

if(TARGET UdpListener)
  waterwall_add_native_executable(udplistener_acl_copy_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/udplistener_acl_copy_test.c
    ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/instance/create.c
    ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/instance/destroy.c)
  set_target_properties(udplistener_acl_copy_test PROPERTIES INTERPROCEDURAL_OPTIMIZATION OFF)
  target_compile_definitions(udplistener_acl_copy_test PRIVATE UDPLISTENER_CREATE_TEST_HOOKS=1)
  target_include_directories(
    udplistener_acl_copy_test
    PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include
      ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include/UdpListener
  )
  if(LINUX)
    target_link_options(udplistener_acl_copy_test PRIVATE
      "-Wl,--wrap=socketacceptorRegister"
      "-Wl,--wrap=socketfilteroptionDeInit"
      "-Wl,--wrap=tunnelDestroy"
    )
    if(TARGET TcpListener)
      target_compile_definitions(udplistener_acl_copy_test PRIVATE LISTENER_PORT_TEST_WITH_TCP=1)
      target_link_libraries(udplistener_acl_copy_test PRIVATE TcpListener)
    endif()
  endif()
  target_link_libraries(udplistener_acl_copy_test PRIVATE UdpListener ww)
  add_waterwall_unit_test(
    waterwall.udplistener_acl_copy_unit
    udplistener_acl_copy_test
    "unit;tunnels;udplistener;acl;allocation;startup"
  )

  if(TARGET TcpUdpListener)
    waterwall_add_native_executable(tcpudplistener_dynamic_provider_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tcpudp/tcpudplistener_dynamic_provider_test.c)
    target_include_directories(
      tcpudplistener_dynamic_provider_test
      PRIVATE
        ${CMAKE_SOURCE_DIR}/tunnels/TcpUdpListener/include
        ${CMAKE_SOURCE_DIR}/tunnels/TcpUdpListener/include/TcpUdpListener
        ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include
        ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include/UdpListener
    )
    target_link_options(tcpudplistener_dynamic_provider_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    target_link_libraries(tcpudplistener_dynamic_provider_test PRIVATE TcpUdpListener UdpListener ww)
    add_waterwall_unit_test(
      waterwall.tcpudplistener_dynamic_provider_unit
      tcpudplistener_dynamic_provider_test
      "unit;tunnels;tcpudplistener;udplistener;udp;dynamic;provider;delegation;tsan"
    )
  endif()

  waterwall_add_native_executable(udplistener_dynamic_endpoint_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/udplistener_dynamic_endpoint_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(udplistener_dynamic_endpoint_test UdpListener)
  target_compile_definitions(udplistener_dynamic_endpoint_test PRIVATE UDPLISTENER_DYNAMIC_ENDPOINT_TEST_HOOKS=1)
  target_link_options(udplistener_dynamic_endpoint_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  if(LINUX)
    target_link_options(udplistener_dynamic_endpoint_test PRIVATE "-Wl,--wrap=wioRead" "-Wl,--wrap=udpSendBuffer"
      "-Wl,--wrap=udppayloadDestroy" "-Wl,--wrap=boundUdpSocketCreate" "-Wl,--wrap=getHRTimeUs")
    waterwall_register_native_test(waterwall.udplistener_activity_unit
      udplistener_dynamic_endpoint_test "unit;tunnels;udplistener;udp;activity;lifetime;tsan"
      ARGUMENTS --activity AGGREGATE waterwall_unit_tests)
  endif()
  target_link_libraries(udplistener_dynamic_endpoint_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.udplistener_dynamic_endpoint_unit
    udplistener_dynamic_endpoint_test
    "unit;tunnels;udplistener;udp;dynamic;endpoint;lifecycle;tsan"
  )
endif()

if(TARGET UdpConnector)
  waterwall_add_native_executable(udpconnector_socket_pool_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/udpconnector_socket_pool_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(udpconnector_socket_pool_test UdpConnector)
  target_compile_definitions(udpconnector_socket_pool_test PRIVATE UDPCONNECTOR_POOL_TEST_HOOKS=1)
  target_link_options(udpconnector_socket_pool_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  if(LINUX)
    target_link_options(udpconnector_socket_pool_test PRIVATE "-Wl,--wrap=wioRead" "-Wl,--wrap=udpSendBuffer" "-Wl,--wrap=wtimerAdd")
    target_link_options(udpconnector_socket_pool_test PRIVATE "-Wl,--wrap=wioWriteDatagramChecked"
      "-Wl,--wrap=socket" "-Wl,--wrap=bind" "-Wl,--wrap=wioGet" "-Wl,--wrap=getHRTimeUs")
    waterwall_register_native_test(waterwall.udpconnector_activity_unit
      udpconnector_socket_pool_test "unit;tunnels;udpconnector;udp;activity;lifetime;tsan"
      ARGUMENTS --activity AGGREGATE waterwall_unit_tests)
  endif()
  target_link_libraries(udpconnector_socket_pool_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.udpconnector_socket_pool_unit
    udpconnector_socket_pool_test
    "unit;tunnels;udpconnector;udp;socket;pool;lifecycle;tsan"
  )
endif()

if(TARGET UdpConnector AND TARGET PacketsToStream AND TARGET PacketGenerator)
  waterwall_add_native_executable(udpconnector_layer_metadata_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/udpconnector_layer_metadata_test.c)
  target_link_libraries(udpconnector_layer_metadata_test PRIVATE
    UdpConnector
    PacketsToStream
    PacketGenerator
    ww
  )
  add_waterwall_unit_test(
    waterwall.udpconnector_layer_metadata_unit
    udpconnector_layer_metadata_test
    "unit;tunnels;udpconnector;packetstostream;layer;metadata"
  )
endif()
