if(NOT WW_BUILD_UNIT_TESTS)
  message(FATAL_ERROR "tests/unittests requires WW_BUILD_UNIT_TESTS=ON")
endif()

# The ww target publishes a PCH for production consumers. Unit tests are many
# independent executables, so inheriting it would create one large PCH per test
# and configuration. Keep PCH enabled for the runtime and tunnel targets only.
set(CMAKE_DISABLE_PRECOMPILE_HEADERS ON)

include_directories(
  ${CMAKE_SOURCE_DIR}/tests/support/c
  ${CMAKE_SOURCE_DIR}/ww
  ${CMAKE_SOURCE_DIR}/ww/base
  ${CMAKE_SOURCE_DIR}/ww/base/internal_types
  ${CMAKE_SOURCE_DIR}/ww/node_builder
  ${CMAKE_SOURCE_DIR}/ww/bufio
  ${CMAKE_SOURCE_DIR}/ww/event
  ${CMAKE_SOURCE_DIR}/ww/net
  ${CMAKE_SOURCE_DIR}/ww/instance
  ${CMAKE_SOURCE_DIR}/ww/libc
  ${CMAKE_SOURCE_DIR}/ww/crypto
  ${CMAKE_SOURCE_DIR}/ww/lwip
  ${CMAKE_SOURCE_DIR}/ww/lwip/contrib/ports/unix/port/include
  ${CMAKE_SOURCE_DIR}/ww/vendor/asmlib
  ${CMAKE_SOURCE_DIR}/ww/vendor/cjson
  ${CMAKE_BINARY_DIR}/ww
  ${CMAKE_BINARY_DIR}/ww/generated
  ${CMAKE_BINARY_DIR}/patched-deps/lwip/src/include
  ${CMAKE_BINARY_DIR}/patched-deps/lwip/contrib
  ${CMAKE_BINARY_DIR}/_deps/cares-build
  ${cares_SOURCE_DIR}
  ${cares_SOURCE_DIR}/include
  ${komihash_SOURCE_DIR}
  ${stc_SOURCE_DIR}/include
)

if(NOT APPLE)
  add_compile_definitions(LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS=1)
endif()

add_custom_target(waterwall_unit_tests)
add_dependencies(waterwall_unit_tests test_support_regression)

include("${CMAKE_SOURCE_DIR}/tests/cmake/TestHelpers.cmake")

# Shared line-failure setup must precede every fixture using its sources and wrappers.
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/failure-fixtures.cmake")

# Runtime, libraries and event delivery.
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/base.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/memory.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/bufio.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/crypto.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/logger.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/core-settings.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/users.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/nodes.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/shutdown.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/worker.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/idle-tables.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/event.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/lines.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/socket-io.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/socket-manager.cmake")

# Devices, stack and packet paths.
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/devices.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/capture.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/tun.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/tun-queues.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/rawsocket.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/lwip.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/lwip-engines.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/ipmanipulator.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/packet-io.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/packet-bridges.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/stream-bridges.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/ping.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/wireguard-encryption.cmake")

# Protocol and application fixtures.
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/api_core.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/api.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/authentication.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/usercontroller.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/connection-fisher.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/connection-stripe.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/dns.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/enet.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/fec.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/gns.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/halfduplex.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/http.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/http-proxy.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/kcp.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/limits.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/mux.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/preconnect.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/quic.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/rdp.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/reality-codec.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/reality-runtime.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/reverse.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/router.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/rtmp.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/socks.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/tcp.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/tls.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/tls-failure.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/trojan-vless.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/udp.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/udp-over-tcp.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/vmess.cmake")

# Shared stream behavior and lifecycle.
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/fragmenter.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/stream-codecs.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/fallback_replay.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/first-payload-window.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/next-init-gate.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/node-contracts.cmake")
include("${WATERWALL_TEST_SOURCE_ROOT}/cmake/native/orderly-shutdown.cmake")

# Register portable fallbacks only after their Linux-specific counterparts.
include("${WATERWALL_UNIT_SOURCE_ROOT}/portable_contract_tests.cmake")
include("${WATERWALL_UNIT_SOURCE_ROOT}/tunnels_abort_runtime_test.cmake")

add_custom_target(check_waterwall_unit_tests
  COMMAND
    "${CMAKE_CTEST_COMMAND}"
    --test-dir "${CMAKE_BINARY_DIR}"
    -C "$<CONFIG>"
    --output-on-failure --no-tests=error
    -L unit -LE source-policy
  DEPENDS waterwall_unit_tests
  USES_TERMINAL
)
