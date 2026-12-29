if(TARGET ww)
  if(TARGET MuxCommon)
    waterwall_add_native_executable(muxcommon_wire_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxcommon_wire_test.c)
    target_link_libraries(muxcommon_wire_test PRIVATE MuxCommon ww)
    add_waterwall_unit_test(waterwall.muxcommon_wire_unit muxcommon_wire_test "unit;mux;wire")
  endif()
endif()

if(TARGET MuxCommon)
  waterwall_add_native_executable(muxcommon_credit_parent_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxcommon_credit_parent_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    LIBRARIES MuxCommon ww)
  target_link_options(muxcommon_credit_parent_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs")
  add_waterwall_unit_test(waterwall.muxcommon_credit_parent_unit muxcommon_credit_parent_test
    "unit;tunnels;mux;credit;flow;reentrant;lifetime;timers")

  waterwall_add_native_executable(muxcommon_credit_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxcommon_credit_test.c
    LIBRARIES MuxCommon ww)
  add_waterwall_unit_test(waterwall.muxcommon_credit_unit muxcommon_credit_test
    "unit;tunnels;mux;credit;geometry")

  waterwall_add_native_executable(muxcommon_child_flow_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxcommon_child_flow_test.c)
  target_link_libraries(muxcommon_child_flow_test PRIVATE MuxCommon ww)
  add_waterwall_unit_test(waterwall.muxcommon_child_flow_unit muxcommon_child_flow_test
    "unit;tunnels;mux;flow;reentrant;lifetime")
endif()

foreach(mux_side Client Server)
  string(TOLOWER "${mux_side}" mux_side_lower)
  set(mux_target "Mux${mux_side}")
  set(mux_test "mux${mux_side_lower}_frame_encoding_test")

  if(TARGET ${mux_target})
    waterwall_add_native_executable(${mux_test} SOURCES "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/${mux_test}.c"
      ${WATERWALL_LINE_FAILURE_WW_SOURCES}
      ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/src/mux_wire.c)
    waterwall_line_failure_test_use_tunnel(${mux_test} ${mux_target})
    target_link_options(${mux_test} PRIVATE
      ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=memoryAllocate"
      "-Wl,--wrap=getHRTimeUs"
      "-Wl,--wrap=sbufConcat"
      "-Wl,--wrap=sbufSpliceReadToBuffer"
      "-Wl,--wrap=sbufSpliceGatherPrefix"
      "-Wl,--wrap=sbufMoveRangeTo"
      "-Wl,--wrap=sbufReadRangeToMemory"
      "-Wl,--wrap=sbufSpliceMaterializeToBuffer"
    )
    target_link_libraries(${mux_test} PRIVATE ww ww_test_support)
    if(LINUX AND TARGET TcpAdapterCommon)
      target_compile_definitions(${mux_test} PRIVATE MUX_FRAME_TCP_ADAPTER=1)
      target_link_options(${mux_test} PRIVATE "-Wl,--wrap=send")
      target_link_libraries(${mux_test} PRIVATE TcpAdapterCommon)
    endif()
    add_waterwall_unit_test(
      waterwall.${mux_test}_unit
      ${mux_test}
      "unit;tunnels;mux;framing"
    )
  endif()
endforeach()

if(TARGET MuxServer)
  waterwall_add_native_executable(muxserver_admission_reentrancy_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxserver_admission_reentrancy_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/src/mux_wire.c)
  waterwall_line_failure_test_use_tunnel(muxserver_admission_reentrancy_test MuxServer)
  target_link_options(muxserver_admission_reentrancy_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs")
  target_link_libraries(muxserver_admission_reentrancy_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.muxserver_admission_reentrancy_unit
    muxserver_admission_reentrancy_test
    "unit;tunnels;muxserver;admission;reentrant;lifetime;ownership;sanitizer"
  )

  waterwall_add_native_executable(muxserver_idle_lifecycle_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxserver_idle_lifecycle_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/src/mux_wire.c)
  waterwall_line_failure_test_use_tunnel(muxserver_idle_lifecycle_test MuxServer)
  target_link_options(muxserver_idle_lifecycle_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=wtimerAdd")
  target_link_libraries(muxserver_idle_lifecycle_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.muxserver_idle_lifecycle_unit
    muxserver_idle_lifecycle_test
    "unit;tunnels;muxserver;idle-table;reentrant;lifetime;ownership;sanitizer"
  )

  waterwall_add_native_executable(muxserver_admission_concurrency_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxserver_admission_concurrency_test.c)
  target_include_directories(muxserver_admission_concurrency_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/MuxServer/include
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/include
  )
  target_link_libraries(muxserver_admission_concurrency_test PRIVATE MuxServer ww)
  add_waterwall_unit_test(
    waterwall.muxserver_admission_concurrency_unit
    muxserver_admission_concurrency_test
    "unit;tunnels;muxserver;admission;concurrency;ownership;tsan;sanitizer"
  )
endif()

if(TARGET MuxClient)
  waterwall_add_native_executable(muxclient_capacity_dispatch_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxclient_capacity_dispatch_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/src/mux_wire.c)
  waterwall_line_failure_test_use_tunnel(muxclient_capacity_dispatch_test MuxClient)
  target_link_options(muxclient_capacity_dispatch_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=wtimerAdd")
  target_link_libraries(muxclient_capacity_dispatch_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.muxclient_capacity_dispatch_unit
    muxclient_capacity_dispatch_test
    "unit;tunnels;muxclient;capacity;cid;dispatch;lifetime;ownership;sanitizer"
  )
endif()

if(TARGET MuxClient AND TARGET MuxServer)
  waterwall_add_native_executable(mux_credit_pair_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/mux_credit_pair_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    LIBRARIES MuxClient MuxServer MuxCommon ww)
  target_link_options(mux_credit_pair_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  add_waterwall_unit_test(waterwall.mux_credit_pair_unit mux_credit_pair_test
    "unit;tunnels;mux;credit;framing;backpressure;reentrant;lifetime;sanitizer")
endif()

if(LINUX AND TARGET MuxClient AND TARGET TlsServer AND TARGET TlsRecordShapingCommon)
  waterwall_add_native_executable(muxclient_tlsserver_close_backpressure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxclient_tlsserver_close_backpressure_test.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/mux_tls_close_backpressure_fixture.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxclient_backpressure_fixture.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsserver_backpressure_fixture.c)
  target_include_directories(muxclient_tlsserver_close_backpressure_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/MuxClient/include
    ${CMAKE_SOURCE_DIR}/tunnels/TlsServer/include
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/include
  )
  target_compile_definitions(muxclient_tlsserver_close_backpressure_test PRIVATE
    TLSSERVER_TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.crt"
    TLSSERVER_TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.key"
  )
  target_link_options(muxclient_tlsserver_close_backpressure_test PRIVATE
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=tlsserverTunnelDownstreamPayload")
  target_link_libraries(muxclient_tlsserver_close_backpressure_test PRIVATE
    MuxClient TlsServer TlsRecordShapingCommon ww
  )
  add_waterwall_unit_test(
    waterwall.muxclient_tlsserver_close_backpressure_unit
    muxclient_tlsserver_close_backpressure_test
    "unit;tunnels;muxclient;tlsserver;tls13_record;backpressure;lifecycle"
  )
endif()

if(LINUX AND TARGET MuxServer AND TARGET TlsClient AND TARGET TlsRecordShapingCommon)
  waterwall_add_native_executable(muxserver_tlsclient_close_backpressure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxserver_tlsclient_close_backpressure_test.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/mux_tls_close_backpressure_fixture.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxserver_backpressure_fixture.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsclient_backpressure_fixture.c)
  target_include_directories(muxserver_tlsclient_close_backpressure_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/MuxServer/include
    ${CMAKE_SOURCE_DIR}/tunnels/TlsClient/include
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/include
  )
  target_include_directories(muxserver_tlsclient_close_backpressure_test BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/TlsClient/boringssl/include
  )
  target_compile_definitions(muxserver_tlsclient_close_backpressure_test PRIVATE
    BORINGSSL_PREFIX=WW_BSSL
    TLSSERVER_TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.crt"
    TLSSERVER_TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.key"
  )
  target_link_options(muxserver_tlsclient_close_backpressure_test PRIVATE
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=tlsclientTunnelUpstreamPayload")
  target_link_libraries(muxserver_tlsclient_close_backpressure_test PRIVATE
    MuxServer TlsClient TlsRecordShapingCommon ww ssl crypto
  )
  add_waterwall_unit_test(
    waterwall.muxserver_tlsclient_close_backpressure_unit
    muxserver_tlsclient_close_backpressure_test
    "unit;tunnels;muxserver;tlsclient;tls13_record;backpressure;lifecycle;ownership"
  )
endif()

if(TARGET MuxClient AND TARGET UdpListener)
  waterwall_add_native_executable(udplistener_mux_shutdown_order_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/udplistener_mux_shutdown_order_test.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/udp/udplistener_shutdown_fixture.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(udplistener_mux_shutdown_order_test MuxClient)
  target_include_directories(udplistener_mux_shutdown_order_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/UdpListener/include
    ${CMAKE_SOURCE_DIR}/ww/managers
  )
  target_link_options(udplistener_mux_shutdown_order_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(udplistener_mux_shutdown_order_test PRIVATE UdpListener ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.udplistener_mux_shutdown_order_unit
    udplistener_mux_shutdown_order_test
    "unit;tunnels;udplistener;mux;shutdown;ordering"
  )
endif()

# Owned-line Finish for a MuxServer that owns its children and borrows their parent.
if(TARGET MuxServer)
  waterwall_add_native_executable(owned_line_finish_muxserver_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/owned_line_finish_muxserver_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/src/mux_wire.c)
  waterwall_line_failure_test_use_tunnel(owned_line_finish_muxserver_test MuxServer)
  target_link_options(owned_line_finish_muxserver_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(owned_line_finish_muxserver_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.owned_line_finish_muxserver_unit
    owned_line_finish_muxserver_test
    "unit;tunnels;mux;line;ownership;lifetime"
  )
endif()

if(LINUX AND TARGET MuxServer AND TARGET VlessServer)
  waterwall_add_native_executable(muxserver_vless_fallback_finish_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/mux/muxserver_vless_fallback_finish_test.c)
  target_include_directories(muxserver_vless_fallback_finish_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/MuxServer/include
    ${CMAKE_SOURCE_DIR}/tunnels/VlessServer/include
    ${CMAKE_SOURCE_DIR}/tunnels/Internals/MuxCommon/include
  )
  target_link_options(muxserver_vless_fallback_finish_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=lineScheduleDelayedTask"
  )
  target_link_libraries(muxserver_vless_fallback_finish_test PRIVATE MuxServer VlessServer ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.muxserver_vless_fallback_finish_unit
    muxserver_vless_fallback_finish_test
    "unit;tunnels;muxserver;vlessserver;fallback;finish;lifetime;reentrant;ownership;sanitizer"
  )
endif()
