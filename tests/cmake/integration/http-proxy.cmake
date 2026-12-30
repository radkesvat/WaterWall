# Explicit integration registrations; preserve namespace and family variants.
if(TARGET HttpProxyServer AND TARGET AuthenticationServer AND TARGET Router AND TARGET Socks5Server)
  add_waterwall_probe_integration_test(waterwall.http_proxy_acceptance http_proxy 60)
  add_waterwall_isolated_test(waterwall.http_proxy_fallback_config
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/http_proxy_fallback_config_test.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>")
  set_tests_properties(waterwall.http_proxy_fallback_config PROPERTIES TIMEOUT 120)
  add_waterwall_test_labels(waterwall.http_proxy_fallback_config "integration" "http" "proxy" "configuration")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND
   TARGET HttpProxyServer AND TARGET TcpListener AND TARGET TcpConnector AND TARGET DomainResolver AND TARGET Router)
  set(_proxy_open_options)
  if(TARGET SpeedLimit)
    list(APPEND _proxy_open_options --speed-limit)
  endif()
  if(TARGET AuthenticationClient AND TARGET AuthenticationServer)
    list(APPEND _proxy_open_options --tracked)
  endif()
  add_waterwall_netns_test(waterwall.http_proxy_open_failures
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/cases/http_proxy/open_failures.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" ${_proxy_open_options})
  set_tests_properties(waterwall.http_proxy_open_failures PROPERTIES TIMEOUT 45)
  add_waterwall_test_labels(waterwall.http_proxy_open_failures "integration" "http" "proxy" "tcp" "dns")
endif()

if(LINUX AND TARGET HttpProxyServer AND TARGET TcpListener AND TARGET TcpConnector)
  add_waterwall_probe_integration_test(waterwall.http_proxy_fallback_halfclose_probe http_proxy_fallback_halfclose_probe 15)
  add_waterwall_test_labels(waterwall.http_proxy_fallback_halfclose_probe "http" "proxy" "tcp")
endif()

if(TARGET HttpProxyServer AND TARGET TrojanServer AND TARGET TcpListener AND TARGET TcpConnector)
  add_waterwall_probe_integration_test(waterwall.http_proxy_connect_trojan http_proxy_connect_trojan 15)
  add_waterwall_test_labels(waterwall.http_proxy_connect_trojan "http" "proxy")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  foreach(mode IN ITEMS noauth local tracked fallback blocked)
    foreach(splice_mode IN ITEMS true false)
      add_waterwall_isolated_test(waterwall.httpproxyserver_${mode}_splice_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpproxyserver_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${mode}" "${splice_mode}")
      set_tests_properties(waterwall.httpproxyserver_${mode}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.httpproxyserver_${mode}_splice_${splice_mode} "integration" "http" "proxy")
      add_waterwall_case_resource_lock(waterwall.httpproxyserver_${mode}_splice_${splice_mode} httpproxyserver_splice)
    endforeach()
  endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND TARGET HttpProxyClient)
  add_waterwall_isolated_test(waterwall.httpproxyclient_pending_dns_shutdown
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpproxyclient_splice_integration.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" pending_shutdown)
  set_tests_properties(waterwall.httpproxyclient_pending_dns_shutdown PROPERTIES TIMEOUT 30)
  add_waterwall_test_labels(waterwall.httpproxyclient_pending_dns_shutdown "integration" "http" "proxy" "lifetime")
  add_waterwall_host_port_lock(waterwall.httpproxyclient_pending_dns_shutdown httpproxyclient_splice)
  set(_hpc_modes connect fixed chunked response_chunked response_eof resolve_fixed)
  if(TARGET HttpProxyServer)
    list(APPEND _hpc_modes resolve_dynamic)
  endif()
  if(TARGET Router)
    list(APPEND _hpc_modes resolve_branch)
  endif()
  foreach(mode IN LISTS _hpc_modes)
    foreach(splice_mode IN ITEMS true false)
      add_waterwall_isolated_test(waterwall.httpproxyclient_${mode}_splice_${splice_mode}
        "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpproxyclient_splice_integration.py"
        "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${mode}" "${splice_mode}" direct)
      set_tests_properties(waterwall.httpproxyclient_${mode}_splice_${splice_mode} PROPERTIES TIMEOUT 60)
      add_waterwall_test_labels(waterwall.httpproxyclient_${mode}_splice_${splice_mode} "integration" "http" "proxy")
      add_waterwall_host_port_lock(waterwall.httpproxyclient_${mode}_splice_${splice_mode} httpproxyclient_splice)
    endforeach()
  endforeach()
  if(TARGET HttpProxyServer)
    foreach(auth IN ITEMS noauth local tracked)
      foreach(mode IN ITEMS connect fixed chunked)
        foreach(splice_mode IN ITEMS true false)
          add_waterwall_isolated_test(waterwall.httpproxyclient_${auth}_${mode}_${splice_mode}
            "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpproxyclient_splice_integration.py"
            "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${mode}" "${splice_mode}" "${auth}")
          set_tests_properties(waterwall.httpproxyclient_${auth}_${mode}_${splice_mode} PROPERTIES TIMEOUT 60)
          add_waterwall_test_labels(waterwall.httpproxyclient_${auth}_${mode}_${splice_mode} "integration" "http" "proxy")
          add_waterwall_host_port_lock(waterwall.httpproxyclient_${auth}_${mode}_${splice_mode} httpproxyclient_splice)
        endforeach()
      endforeach()
    endforeach()
  endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND TARGET HttpProxyClient AND TARGET TlsClient AND TARGET TlsServer)
  # TLS disables splice for this topology; enabled mode checks that capability gate.
  add_waterwall_isolated_test(waterwall.httpproxyclient_tls_splice_true
    "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/httpproxyclient_splice_integration.py"
    "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" connect true tls)
  set_tests_properties(waterwall.httpproxyclient_tls_splice_true PROPERTIES TIMEOUT 60)
  add_waterwall_test_labels(waterwall.httpproxyclient_tls_splice_true "integration" "http" "proxy")
  add_waterwall_host_port_lock(waterwall.httpproxyclient_tls_splice_true httpproxyclient_splice)
endif()
