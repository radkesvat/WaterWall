if(TARGET ww)
  if(TARGET FakeTcpHeaderCommon)
    waterwall_add_native_executable(fake_tcp_header_wire_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/fake_tcp_header/fake_tcp_header_wire_test.c)
    target_link_libraries(fake_tcp_header_wire_test PRIVATE FakeTcpHeaderCommon ww)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
      target_compile_definitions(fake_tcp_header_wire_test PRIVATE FAKE_TCP_HEADER_RANDOM_FIXTURE=1)
      target_link_options(fake_tcp_header_wire_test PRIVATE "-Wl,--wrap=fastRand32")
    endif()
    add_waterwall_unit_test(waterwall.fake_tcp_header_wire_unit fake_tcp_header_wire_test "unit;fake-tcp;wire")
  endif()

  if(TARGET FakeTcpHeaderClient AND TARGET FakeTcpHeaderServer)
    waterwall_add_native_executable(fake_tcp_header_nodes_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/fake_tcp_header/fake_tcp_header_nodes_test.c)
    target_link_libraries(fake_tcp_header_nodes_test PRIVATE FakeTcpHeaderClient FakeTcpHeaderServer FakeTcpHeaderCommon ww)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
      target_compile_definitions(fake_tcp_header_nodes_test PRIVATE FAKE_TCP_HEADER_CALLBACK_FIXTURE=1)
      target_link_options(fake_tcp_header_nodes_test PRIVATE
        "-Wl,--wrap=bufferpoolGetLargeBuffer" "-Wl,--wrap=bufferpoolGetSmallBuffer"
        "-Wl,--wrap=bufferpoolGetMediumBuffer" "-Wl,--wrap=bufferpoolGetBestFit"
        "-Wl,--wrap=bufferpoolTryGetBestFit" "-Wl,--wrap=bufferpoolGetSpliceBuffer"
        "-Wl,--wrap=bufferpoolReuseBuffer" "-Wl,--wrap=sbufDestroy"
        "-Wl,--wrap=nodelibraryLoadByTypeName" "-Wl,--wrap=cJSON_Delete")
      if(TARGET IpOverrider)
        target_link_libraries(fake_tcp_header_nodes_test PRIVATE IpOverrider)
        target_compile_definitions(fake_tcp_header_nodes_test PRIVATE FAKE_TCP_HEADER_IPOVERRIDER_FIXTURE=1)
      endif()
    endif()
    add_waterwall_unit_test(waterwall.fake_tcp_header_nodes_unit fake_tcp_header_nodes_test "unit;tunnels;fake-tcp;configuration")
  endif()
endif()

if(TARGET IpOverrider)
  waterwall_add_native_executable(ipoverrider_node_gate_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/ipoverrider/ipoverrider_node_gate_test.c)
  target_include_directories(ipoverrider_node_gate_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/IpOverrider/include
    ${CMAKE_SOURCE_DIR}/tunnels/IpOverrider/include/IpOverrider
  )
  target_link_libraries(ipoverrider_node_gate_test PRIVATE IpOverrider ww)
  add_waterwall_unit_test(
    waterwall.ipoverrider_node_gate_unit
    ipoverrider_node_gate_test
    "unit;tunnels;ipoverrider;chance;only120"
  )
endif()

if(TARGET Disturber)
  waterwall_add_native_executable(disturber_packet_lifecycle_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/disturber/disturber_packet_lifecycle_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(disturber_packet_lifecycle_test Disturber)
  target_link_options(disturber_packet_lifecycle_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
  )
  target_link_libraries(disturber_packet_lifecycle_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.disturber_packet_lifecycle_unit
    disturber_packet_lifecycle_test
    "unit;tunnels;disturber;packet;finish;lifecycle;affinity;ownership"
  )
endif()

if(TARGET JunkDatagramSender)
  waterwall_add_native_executable(junkdatagramsender_packet_lifecycle_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/junk/junkdatagramsender_packet_lifecycle_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(junkdatagramsender_packet_lifecycle_test JunkDatagramSender)
  target_link_options(junkdatagramsender_packet_lifecycle_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=sbufDuplicateByPool"
  )
  target_link_libraries(junkdatagramsender_packet_lifecycle_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.junkdatagramsender_packet_lifecycle_unit
    junkdatagramsender_packet_lifecycle_test
    "unit;tunnels;junkdatagramsender;packet;finish;delayed;buffers;ownership"
  )
endif()

if(TARGET PacketGenerator AND TARGET PingCommon)
  waterwall_add_native_executable(packetgenerator_packets_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_io/packetgenerator_packets_test.c)
  target_link_libraries(packetgenerator_packets_test PRIVATE PacketGenerator PingCommon ww)
  add_waterwall_unit_test(
    waterwall.packetgenerator_packets_unit
    packetgenerator_packets_test
    "unit;tunnels;packetgenerator;packet-analysis;configuration;ping;ping6"
  )
endif()

if(TARGET PacketCounter)
  waterwall_add_native_executable(packetcounter_protocol_settings_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_io/packetcounter_protocol_settings_test.c)
  target_link_libraries(packetcounter_protocol_settings_test PRIVATE PacketCounter ww)
  add_waterwall_unit_test(
    waterwall.packetcounter_protocol_settings_unit
    packetcounter_protocol_settings_test
    "unit;tunnels;packetcounter;packet-analysis;configuration"
  )
endif()

if(TARGET SynReply)
  waterwall_add_native_executable(synreply_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_io/synreply_test.c)
  target_link_libraries(synreply_test PRIVATE SynReply ww)
  add_waterwall_unit_test(
    waterwall.synreply_unit
    synreply_test
    "unit;tunnels;synreply;packet;checksum;lifecycle"
  )
endif()

if(TARGET PacketDuplicator AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  waterwall_add_native_executable(packetduplicator_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_io/packetduplicator_test.c)
  target_link_libraries(packetduplicator_test PRIVATE PacketDuplicator ww)
  target_link_options(packetduplicator_test PRIVATE "-Wl,--wrap=nodemanagerGetConfigNodeByName" "-Wl,--wrap=fastRand32")
  add_waterwall_unit_test(waterwall.packetduplicator_unit packetduplicator_test
    "unit;tunnels;packet;topology;configuration;checksum;lifecycle")
endif()

if(TARGET PacketSplitStream AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
  waterwall_add_native_executable(packetsplitstream_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_io/packetsplitstream_test.c)
  target_link_libraries(packetsplitstream_test PRIVATE PacketSplitStream ww)
  target_link_options(packetsplitstream_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=nodemanagerGetConfigNodeByName")
  add_waterwall_unit_test(waterwall.packetsplitstream_unit packetsplitstream_test
    "unit;tunnels;packet;topology;lifecycle")
endif()
