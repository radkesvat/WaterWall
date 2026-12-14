# All API probes run on loopback inside the existing private network namespace.
if(INCLUDE_API_SERVER AND INCLUDE_AUTHENTICATION_SERVER AND INCLUDE_TCP_LISTENER)
  add_waterwall_probe_integration_test(waterwall.api_authentication_server_views api_authentication_server_views 30)
  add_waterwall_probe_integration_test(waterwall.api_admin_cli api_admin_cli 30)
  add_waterwall_probe_integration_test(waterwall.api_authentication_audit api_authentication_audit 30)
endif()

if(INCLUDE_API_SERVER AND INCLUDE_AUTHENTICATION_CLIENT AND INCLUDE_AUTHENTICATION_SERVER AND INCLUDE_TCP_LISTENER)
  add_waterwall_probe_integration_test(waterwall.api_tcp_status api_tcp_status 30)
  if(TARGET WaterwallAccounts AND TARGET Socks5Server AND TARGET TcpConnector)
    add_waterwall_netns_test(waterwall.authentication_two_locations
      "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/cases/authentication_two_locations/probe.py"
      "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "$<TARGET_FILE:WaterwallAccounts>")
    set_tests_properties(waterwall.authentication_two_locations PROPERTIES TIMEOUT 120)
    add_waterwall_test_labels(waterwall.authentication_two_locations integration tunnels probe authentication)
  endif()
  add_waterwall_probe_integration_test(waterwall.api_multiconfig_status api_multiconfig_status 30)
  if(INCLUDE_HTTP_SERVER)
    add_waterwall_probe_integration_test(waterwall.api_http_status api_http_status 30)
  endif()
  if(INCLUDE_KCP_CLIENT AND INCLUDE_KCP_SERVER AND INCLUDE_UDP_LISTENER AND INCLUDE_UDP_CONNECTOR)
    add_waterwall_probe_integration_test(waterwall.api_kcp_status api_kcp_status 30)
  endif()
endif()
