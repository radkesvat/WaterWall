# Explicit native registrations; included in dependency order by unittests/CMakeLists.txt.
if(LINUX)
  foreach(fisher_side Client Server)
    if(TARGET ConnectionFisher${fisher_side})
      string(TOLOWER "${fisher_side}" fisher_lower)
      foreach(mode IN ITEMS splice no_splice)
        set(fisher_target "connectionfisher${fisher_lower}_${mode}_test")
        waterwall_add_native_executable(${fisher_target} SUPPORT SOURCES
          "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/connectionfisher/connectionfisher_splice_test.c"
          ${WATERWALL_LINE_FAILURE_WW_SOURCES})
        waterwall_line_failure_test_use_tunnel(${fisher_target} ConnectionFisher${fisher_side})
        target_link_libraries(${fisher_target} PRIVATE ww)
        target_link_options(${fisher_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
          "-Wl,--wrap=read" "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=sbufAppendMerge"
          "-Wl,--wrap=sbufDuplicate")
        if(fisher_side STREQUAL "Server")
          target_compile_definitions(${fisher_target} PRIVATE TEST_FISHER_SERVER=1)
        endif()
        if(mode STREQUAL "no_splice")
          target_compile_definitions(${fisher_target} PRIVATE WW_HAVE_SPLICE=0)
        endif()
        add_dependencies(waterwall_unit_tests ${fisher_target})
        add_waterwall_unit_test(waterwall.connectionfisher${fisher_lower}_${mode}_unit ${fisher_target}
          "unit;tunnels;connectionfisher;splice;handshake;reentrant;lifetime")
      endforeach()
    endif()
  endforeach()
endif()

if(LINUX)
  foreach(uot_side Client Server)
    if(TARGET UdpOverTcp${uot_side})
      string(TOLOWER "${uot_side}" uot_lower)
      foreach(mode IN ITEMS splice no_splice)
        set(uot_target "udpovertcp${uot_lower}_${mode}_test")
        waterwall_add_native_executable(${uot_target} SUPPORT SOURCES
          "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp_over_tcp/udp_over_tcp_splice_test.c"
          ${WATERWALL_LINE_FAILURE_WW_SOURCES})
        waterwall_line_failure_test_use_tunnel(${uot_target} UdpOverTcp${uot_side})
        target_link_libraries(${uot_target} PRIVATE ww)
        target_link_options(${uot_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
          "-Wl,--wrap=read" "-Wl,--wrap=bufferqueueReserveExtra")
        if(uot_side STREQUAL "Server")
          target_compile_definitions(${uot_target} PRIVATE TEST_UOT_SERVER=1)
        endif()
        if(mode STREQUAL "no_splice")
          target_compile_definitions(${uot_target} PRIVATE WW_HAVE_SPLICE=0)
        endif()
        add_dependencies(waterwall_unit_tests ${uot_target})
        add_waterwall_unit_test(waterwall.udpovertcp${uot_lower}_${mode}_unit ${uot_target}
          "unit;tunnels;udpovertcp;splice;framing;udp;tcp;lifetime")
      endforeach()
    endif()
  endforeach()
endif()

if(LINUX)
  foreach(limiter_entry "SoftIpLimiter|softiplimiter" "SpeedLimit|speedlimit")
    string(REPLACE "|" ";" limiter_fields "${limiter_entry}")
    list(GET limiter_fields 0 limiter_node)
    list(GET limiter_fields 1 limiter_family)
    if(TARGET ${limiter_node})
      foreach(mode IN ITEMS splice no_splice)
        set(limiter_target "${limiter_family}_${mode}_test")
        waterwall_add_native_executable(${limiter_target} SUPPORT SOURCES
          "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/${limiter_family}/${limiter_family}_splice_test.c"
          ${WATERWALL_LINE_FAILURE_WW_SOURCES})
        waterwall_line_failure_test_use_tunnel(${limiter_target} ${limiter_node})
        if(limiter_node STREQUAL "SpeedLimit")
          target_sources(${limiter_target} PRIVATE ${CMAKE_SOURCE_DIR}/ww/net/traffic_shaper.c)
        endif()
        target_link_libraries(${limiter_target} PRIVATE ww)
        target_link_options(${limiter_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
        if(mode STREQUAL "no_splice")
          target_compile_definitions(${limiter_target} PRIVATE WW_HAVE_SPLICE=0)
        else()
          target_link_options(${limiter_target} PRIVATE "-Wl,--wrap=read")
        endif()
        add_dependencies(waterwall_unit_tests ${limiter_target})
        add_waterwall_unit_test(waterwall.${limiter_family}_${mode}_unit ${limiter_target}
          "unit;tunnels;${limiter_family};splice;flow;lifetime")
      endforeach()
    endif()
  endforeach()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET HeaderClient AND TARGET Bridge AND TARGET BlackHole
   AND TARGET UserController AND TARGET JunkDatagramSender)
  waterwall_add_native_executable(easy_nodes_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_test.c ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_header.c ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_bridge.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_user.c ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_junk.c)
  target_link_libraries(easy_nodes_splice_test PRIVATE HeaderClient Bridge BlackHole UserController AuthenticationClient JunkDatagramSender ww)
  target_link_options(easy_nodes_splice_test PRIVATE
    "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer" "-Wl,--wrap=snprintf" "-Wl,--wrap=__snprintf_chk"
    "-Wl,--wrap=authenticationclientUserObservePayload"
    "-Wl,--wrap=authenticationclientUserBandwidthPreview"
    "-Wl,--wrap=authenticationclientUserCommitDelivery"
    "-Wl,--wrap=authenticationclientUserReleaseConnection")
  add_dependencies(waterwall_unit_tests easy_nodes_splice_test)
  add_waterwall_unit_test(waterwall.easy_nodes_splice_unit easy_nodes_splice_test "unit;tunnels;splice;buffers;ownership")
endif()

if(TARGET TrojanClient AND UNIX AND NOT APPLE)
  foreach(mode IN ITEMS splice no_splice)
    set(trojan_test trojanclient_${mode}_test)
    waterwall_add_native_executable(${trojan_test} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/trojan/trojanclient_splice_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(${trojan_test} TrojanClient)
    target_link_options(${trojan_test} PRIVATE "-Wl,--wrap=memoryAllocate")
    target_link_libraries(${trojan_test} PRIVATE ww)
    target_link_options(${trojan_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=wtimerReset")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${trojan_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${trojan_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    add_dependencies(waterwall_unit_tests ${trojan_test})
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
    add_dependencies(waterwall_unit_tests ${trojan_server_test})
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
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=lineScheduleDelayedTask"
      "-Wl,--wrap=authenticationclientGetUserByUUIDWithProfile")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${vless_server_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${vless_server_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    add_dependencies(waterwall_unit_tests ${vless_server_test})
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
      "-Wl,--wrap=bufferqueueTryPushBack" "-Wl,--wrap=wtimerReset")
    if(mode STREQUAL "no_splice")
      target_compile_definitions(${vless_test} PRIVATE WW_HAVE_SPLICE=0)
    else()
      target_link_options(${vless_test} PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
    endif()
    add_dependencies(waterwall_unit_tests ${vless_test})
    add_waterwall_unit_test(waterwall.vlessclient_${mode}_unit ${vless_test}
      "unit;tunnels;vless;splice;framing;lifetime")
  endforeach()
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

      endif()
      target_link_options(${socks_est_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
      target_link_libraries(${socks_est_target} PRIVATE Socks5${socks_side} ww)
      add_dependencies(waterwall_unit_tests ${socks_est_target})
      add_waterwall_unit_test(waterwall.socks5${socks_lower}_est_flow_unit ${socks_est_target} "unit;tunnels;socks;flow;lifetime")
    endif()
  endforeach()
endif()

if(LINUX AND TARGET DomainResolver)
  waterwall_add_native_executable(domainresolver_flow_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_flow_test.c)
  target_link_options(domainresolver_flow_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=lineResolveDomainServiceAsync" "-Wl,--wrap=lineResolveDomainOnResolverFamilyAsync")
  target_link_libraries(domainresolver_flow_test PRIVATE DomainResolver ww)
  add_dependencies(waterwall_unit_tests domainresolver_flow_test)
  add_waterwall_unit_test(waterwall.domainresolver_flow_unit domainresolver_flow_test "unit;tunnels;dns;flow;lifetime")
  waterwall_add_native_executable(domainresolver_transport_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_transport_test.c)
  target_link_options(domainresolver_transport_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(domainresolver_transport_test PRIVATE DomainResolver ww ww_test_support)
  add_dependencies(waterwall_unit_tests domainresolver_transport_test)
  add_waterwall_unit_test(waterwall.domainresolver_transport_unit domainresolver_transport_test "unit;tunnels;dns;flow;lifetime")
  waterwall_add_native_executable(domainresolver_configuration_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_configuration_test.c)
  target_link_libraries(domainresolver_configuration_test PRIVATE DomainResolver ww)
  add_dependencies(waterwall_unit_tests domainresolver_configuration_test)
  add_waterwall_unit_test(waterwall.domainresolver_configuration_unit domainresolver_configuration_test "unit;tunnels;dns;configuration")
endif()

if(LINUX AND TARGET TcpUdpConnector AND TARGET UdpConnector)
  waterwall_add_native_executable(domainresolver_udp_routes_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_udp_routes_test.c
            ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/domainresolver/domainresolver_udp_lookup_fixture.c
    LIBRARIES TcpUdpConnector UdpConnector ww)
  target_link_options(domainresolver_udp_routes_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=wioWriteDatagram" "-Wl,--wrap=lineResolveDomainServiceAsync" "-Wl,--wrap=workerResolveDomainServiceAsync")
  add_dependencies(waterwall_unit_tests domainresolver_udp_routes_test)
  add_waterwall_unit_test(waterwall.domainresolver_udp_routes_unit domainresolver_udp_routes_test "unit;tunnels;dns;udp;flow;lifetime")
endif()

if(LINUX AND TARGET ConnectionFisherServer)
  waterwall_add_native_executable(connectionfisherserver_est_reentry_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/connectionfisher/connectionfisherserver_est_reentry_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(connectionfisherserver_est_reentry_test ConnectionFisherServer)
  target_link_options(connectionfisherserver_est_reentry_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(connectionfisherserver_est_reentry_test PRIVATE ww)
  add_dependencies(waterwall_unit_tests connectionfisherserver_est_reentry_test)
  add_waterwall_unit_test(waterwall.connectionfisherserver_est_reentry_unit connectionfisherserver_est_reentry_test "unit;tunnels;connectionfisherserver;est;reentrant;lifetime;ownership")
endif()

if(LINUX)
  foreach(est_entry "HeaderServer|header" "SoftIpLimiter|softiplimiter" "VlessServer|vless")
    string(REPLACE "|" ";" est_fields "${est_entry}")
    list(GET est_fields 0 est_node)
    list(GET est_fields 1 est_family)
    if(TARGET ${est_node})
      string(TOLOWER "${est_node}" est_lower)
      set(est_target "${est_lower}_est_ordering_test")
      waterwall_add_native_executable(${est_target} SOURCES "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/${est_family}/${est_target}.c" ${WATERWALL_LINE_FAILURE_WW_SOURCES})
      waterwall_line_failure_test_use_tunnel(${est_target} ${est_node})
      target_link_options(${est_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
      if(est_node STREQUAL "SoftIpLimiter")
        target_link_options(${est_target} PRIVATE "-Wl,--wrap=sbufAppendMerge")
      endif()
      target_link_libraries(${est_target} PRIVATE ww)
      add_dependencies(waterwall_unit_tests ${est_target})
      add_waterwall_unit_test(waterwall.${est_lower}_est_ordering_unit ${est_target} "unit;tunnels;${est_lower};lifecycle;reentry")
    endif()
  endforeach()
endif()

# Keep ordinary HalfDuplex behavior covered when splice APIs are unavailable.
