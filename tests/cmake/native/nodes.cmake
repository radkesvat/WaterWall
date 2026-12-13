if(TARGET ww)
  include("${CMAKE_SOURCE_DIR}/tests/unittests/external_node_abi.cmake")
endif()

if(TARGET ww AND LINUX AND UNIX)
  waterwall_add_native_executable(node_manager_startup_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/core/node_manager_startup_test.c
    ${CMAKE_SOURCE_DIR}/core/imported_tunnels.c)
  target_include_directories(node_manager_startup_test PRIVATE ${CMAKE_SOURCE_DIR}/core)
  target_link_libraries(node_manager_startup_test PRIVATE ww)
  if(TARGET BlackHole)
    target_link_libraries(node_manager_startup_test PRIVATE BlackHole)
    target_compile_definitions(node_manager_startup_test PRIVATE WW_TEST_BLACKHOLE_SINK=1)
  endif()
  target_link_options(node_manager_startup_test PRIVATE "-Wl,--wrap=applicationShutdownWasRequested")
  add_waterwall_unit_test(waterwall.node_manager_startup_unit node_manager_startup_test "unit;node-manager;startup;bufio")

  waterwall_add_native_executable(node_manager_stop_once_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/node_manager_stop_once_test.c)
  target_link_libraries(node_manager_stop_once_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.node_manager_stop_once_unit
    node_manager_stop_once_test
    "unit;node-manager;shutdown;lifetime"
  )

  waterwall_add_native_executable(node_manager_map_invariant_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/node_manager_map_invariant_test.c)
  target_link_libraries(node_manager_map_invariant_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.node_manager_map_invariant_unit
    node_manager_map_invariant_test
    "unit;node-manager;configuration;capacity;lifetime"
  )

  waterwall_add_native_executable(node_layer_validation_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/node_layer_validation_test.c)
  target_link_libraries(node_layer_validation_test PRIVATE ww)
  if(TARGET MuxClient AND TARGET MuxServer AND TARGET TcpListener AND TARGET TcpConnector)
    target_link_libraries(node_layer_validation_test PRIVATE MuxClient MuxServer TcpListener TcpConnector)
    target_compile_definitions(node_layer_validation_test PRIVATE WW_TEST_REAL_TCP_MUX_NODES=1)
  endif()
  if(TARGET HeaderClient AND TARGET Bridge AND TARGET UserController AND TARGET BlackHole
      AND TARGET ReverseClient AND TARGET JunkDatagramSender)
    target_link_libraries(node_layer_validation_test PRIVATE HeaderClient Bridge UserController BlackHole ReverseClient JunkDatagramSender)
    target_compile_definitions(node_layer_validation_test PRIVATE WW_TEST_EASY_SPLICE_NODES=1)
  endif()
  if(TARGET UdpListener AND TARGET UdpConnector AND TARGET TcpUdpListener AND TARGET TcpUdpConnector)
    target_link_libraries(node_layer_validation_test PRIVATE UdpListener UdpConnector
      TcpUdpListener TcpUdpConnector TcpListener TcpConnector)
    target_compile_definitions(node_layer_validation_test PRIVATE WW_TEST_UDP_SPLICE_NODES=1)
  endif()
  add_waterwall_unit_test(
    waterwall.node_layer_validation_unit
    node_layer_validation_test
    "unit;node-manager;validation;layer;capabilities"
  )

  # Exercise unsupported-platform eligibility using the same production chain implementation.
  waterwall_add_native_executable(node_layer_validation_no_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/node_layer_validation_test.c
    ${CMAKE_SOURCE_DIR}/ww/net/chain.c)
  target_compile_definitions(node_layer_validation_no_splice_test PRIVATE WW_HAVE_SPLICE=0)
  target_link_libraries(node_layer_validation_no_splice_test PRIVATE ww)
  if(TARGET MuxClient AND TARGET MuxServer AND TARGET TcpListener AND TARGET TcpConnector)
    target_link_libraries(node_layer_validation_no_splice_test PRIVATE MuxClient MuxServer TcpListener TcpConnector)
    target_compile_definitions(node_layer_validation_no_splice_test PRIVATE WW_TEST_REAL_TCP_MUX_NODES=1)
  endif()
  if(TARGET HeaderClient AND TARGET Bridge AND TARGET UserController AND TARGET BlackHole
      AND TARGET ReverseClient AND TARGET JunkDatagramSender)
    target_link_libraries(node_layer_validation_no_splice_test PRIVATE HeaderClient Bridge UserController BlackHole ReverseClient JunkDatagramSender)
    target_compile_definitions(node_layer_validation_no_splice_test PRIVATE WW_TEST_EASY_SPLICE_NODES=1)
  endif()
  if(TARGET UdpListener AND TARGET UdpConnector AND TARGET TcpUdpListener AND TARGET TcpUdpConnector)
    target_link_libraries(node_layer_validation_no_splice_test PRIVATE UdpListener UdpConnector
      TcpUdpListener TcpUdpConnector TcpListener TcpConnector)
    target_compile_definitions(node_layer_validation_no_splice_test PRIVATE WW_TEST_UDP_SPLICE_NODES=1)
  endif()
  if(TARGET HalfDuplexClient AND TARGET HalfDuplexServer)
    foreach(target IN ITEMS node_layer_validation_test node_layer_validation_no_splice_test)
      target_link_libraries(${target} PRIVATE HalfDuplexClient HalfDuplexServer)
      target_compile_definitions(${target} PRIVATE WW_TEST_HALFDUPLEX_SPLICE_NODES=1)
    endforeach()
  endif()
  if(TARGET Router AND TARGET SniffRouter)
    foreach(target IN ITEMS node_layer_validation_test node_layer_validation_no_splice_test)
      target_link_libraries(${target} PRIVATE Router SniffRouter)
      target_compile_definitions(${target} PRIVATE WW_TEST_ROUTER_SPLICE_NODES=1)
    endforeach()
  endif()
  if(TARGET ReverseServer AND TARGET Bridge)
    foreach(target IN ITEMS node_layer_validation_test node_layer_validation_no_splice_test)
      target_link_libraries(${target} PRIVATE ReverseServer Bridge)
      target_compile_definitions(${target} PRIVATE WW_TEST_REVERSE_SERVER_SPLICE=1)
    endforeach()
  endif()
  if(TARGET Socks5Client AND TARGET Socks5Server AND TARGET DomainResolver)
    foreach(target IN ITEMS node_layer_validation_test node_layer_validation_no_splice_test)
      target_link_libraries(${target} PRIVATE Socks5Client Socks5Server DomainResolver)
      target_compile_definitions(${target} PRIVATE WW_TEST_SOCKS_SPLICE_NODES=1)
    endforeach()
  endif()
  if(TARGET HeaderServer AND TARGET KeepAliveClient AND TARGET KeepAliveServer)
    foreach(target IN ITEMS node_layer_validation_test node_layer_validation_no_splice_test)
      target_link_libraries(${target} PRIVATE HeaderServer KeepAliveClient KeepAliveServer)
      target_compile_definitions(${target} PRIVATE WW_TEST_FRAMED_SPLICE_NODES=1)
    endforeach()
  endif()
  add_waterwall_unit_test(
    waterwall.node_layer_validation_no_splice_unit
    node_layer_validation_no_splice_test
    "unit;node-manager;validation;layer;capabilities"
  )
endif()
