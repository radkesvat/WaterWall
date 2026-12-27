if(TARGET ww)
  if(TARGET DomainResolver)
    waterwall_add_native_executable(domainresolver_line_layout_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_line_layout_test.c)
    target_link_libraries(domainresolver_line_layout_test PRIVATE DomainResolver ww)
    add_waterwall_unit_test(waterwall.domainresolver_line_layout_unit domainresolver_line_layout_test
      "unit;net;line;chain;domainresolver")
  endif()
endif()

if(LINUX AND TARGET DomainResolver)
  waterwall_add_native_executable(domainresolver_flow_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_flow_test.c)
  target_link_options(domainresolver_flow_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=lineResolveDomainServiceAsync" "-Wl,--wrap=lineResolveDomainOnResolverFamilyAsync")
  target_link_libraries(domainresolver_flow_test PRIVATE DomainResolver ww ww_test_support)
  add_waterwall_unit_test(waterwall.domainresolver_flow_unit domainresolver_flow_test "unit;tunnels;dns;flow;lifetime")
  waterwall_add_native_executable(domainresolver_transport_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_transport_test.c)
  target_link_options(domainresolver_transport_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs")
  target_link_libraries(domainresolver_transport_test PRIVATE DomainResolver ww ww_test_support)
  add_waterwall_unit_test(waterwall.domainresolver_transport_unit domainresolver_transport_test "unit;tunnels;dns;flow;lifetime")
  waterwall_add_native_executable(domainresolver_configuration_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_configuration_test.c)
  target_link_libraries(domainresolver_configuration_test PRIVATE DomainResolver ww)
  add_waterwall_unit_test(waterwall.domainresolver_configuration_unit domainresolver_configuration_test "unit;tunnels;dns;configuration")
endif()

if(LINUX AND TARGET TcpUdpConnector AND TARGET UdpConnector)
  waterwall_add_native_executable(domainresolver_udp_routes_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_udp_routes_test.c
            ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_udp_lookup_fixture.c
    LIBRARIES TcpUdpConnector UdpConnector ww)
  target_link_options(domainresolver_udp_routes_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=socket" "-Wl,--wrap=bind" "-Wl,--wrap=wioGet"
    "-Wl,--wrap=wioWriteDatagramChecked" "-Wl,--wrap=lineResolveDomainServiceAsync" "-Wl,--wrap=workerResolveDomainServiceAsync")
  waterwall_register_native_test(waterwall.domainresolver_udp_local_routes_unit
    domainresolver_udp_routes_test "unit;tunnels;dns;udp;flow;lifetime"
    ARGUMENTS --local-udp AGGREGATE waterwall_unit_tests)
  add_waterwall_unit_test(waterwall.domainresolver_udp_routes_unit domainresolver_udp_routes_test "unit;tunnels;dns;udp;flow;lifetime")
endif()
