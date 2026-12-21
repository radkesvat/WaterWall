if(TARGET Ipv4StreamCodec)
  waterwall_add_native_executable(ipv4_stream_codec_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_bridges/ipv4_stream_codec_test.c)
  target_link_libraries(ipv4_stream_codec_test PRIVATE Ipv4StreamCodec ww)
  add_waterwall_unit_test(waterwall.ipv4_stream_codec_unit ipv4_stream_codec_test "unit;tunnels;ipv4;codec")
endif()

# StreamToPackets active-source ownership and per-flow return-line selection.
# Built like the line-failure tests so the buffer ledger and the worker
# environment see the tunnel's own (never-IPO) translation units.
if(TARGET StreamToPackets)
  waterwall_add_native_executable(streamtopackets_ownership_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_bridges/streamtopackets_ownership_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(streamtopackets_ownership_test StreamToPackets)
  target_compile_definitions(streamtopackets_ownership_test PRIVATE WW_STREAMTOPACKETS_SELECTION_TEST_SEAM=1)
  # Eviction has to keep its "every old-source line is closed" promise even when a
  # worker message cannot be posted, which only an injected rejection can reach.
  target_link_options(streamtopackets_ownership_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=sendWorkerMessageForceQueueRetainOnRefusal"
  )
  target_link_libraries(streamtopackets_ownership_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.streamtopackets_ownership_unit
    streamtopackets_ownership_test
    "unit;tunnels;streamtopackets;ownership;affinity;lifetime;tsan"
  )
endif()

# Cross-worker inner-flow affinity restoration in both stream/packet bridge
# decoders. One executable per tunnel: several tunnels ship a structure.h and one
# translation unit must only ever see the tunnel it is testing.
if(TARGET PacketsToStream)
  waterwall_add_native_executable(packetstostream_bridge_affinity_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/packet_bridges/packetstostream_bridge_affinity_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(packetstostream_bridge_affinity_test PacketsToStream)
  target_link_options(packetstostream_bridge_affinity_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(packetstostream_bridge_affinity_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.packetstostream_bridge_affinity_unit
    packetstostream_bridge_affinity_test
    "unit;tunnels;packetstostream;affinity"
  )
endif()
