if(TARGET RdpCommon)
  waterwall_add_native_executable(rdp_common_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_common_test.c
    LIBRARIES RdpCommon ww)
  add_waterwall_unit_test(waterwall.rdp_common_unit rdp_common_test "unit;tunnels;rdp;protocol;crypto")
endif()

if(TARGET RdpServer AND TARGET TlsServer)
  waterwall_add_native_executable(rdp_server_lifecycle_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_server_lifecycle_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/NextInitGate/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip"
    LIBRARIES RdpServer RdpCommon TlsServer ww)
  add_waterwall_unit_test(waterwall.rdp_server_lifecycle_unit rdp_server_lifecycle_test "unit;tunnels;rdp;lifetime")
endif()

if(TARGET RdpServer AND TARGET TlsServer)
  waterwall_add_native_executable(rdp_records_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_records_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/NextInitGate/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip"
    LIBRARIES RdpServer RdpCommon TlsServer ww)
  add_waterwall_unit_test(waterwall.rdp_records_unit rdp_records_test "unit;tunnels;rdp")
endif()

if(TARGET RdpServer AND TARGET TlsServer)
  waterwall_add_native_executable(rdp_config_server_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_config_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/NextInitGate/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip"
    LIBRARIES RdpServer RdpCommon TlsServer ww)
  add_waterwall_unit_test(waterwall.rdp_config_server_unit rdp_config_server_test "unit;tunnels;rdp;config")
endif()

if(TARGET RdpClient AND TARGET TlsClient)
  waterwall_add_native_executable(rdp_config_client_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_config_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip" RDP_CONFIG_TEST_CLIENT
    LIBRARIES RdpClient RdpCommon TlsClient ww)
  add_waterwall_unit_test(waterwall.rdp_config_client_unit rdp_config_client_test "unit;tunnels;rdp;config")
endif()

if(TARGET RdpClient AND TARGET TlsClient)
  waterwall_add_native_executable(rdp_client_lifecycle_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_client_lifecycle_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip"
    LIBRARIES RdpClient RdpCommon TlsClient WaterWall::BoringSSL ww)
  add_waterwall_unit_test(waterwall.rdp_client_lifecycle_unit rdp_client_lifecycle_test "unit;tunnels;rdp;lifetime")
endif()

if(TARGET RdpServer AND TARGET TlsServer)
  waterwall_add_native_executable(rdp_server_fallback_race_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_server_fallback_race_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/NextInitGate/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip"
    LIBRARIES RdpServer RdpCommon TlsServer ww)
  add_waterwall_unit_test(waterwall.rdp_server_fallback_race_unit rdp_server_fallback_race_test "unit;tunnels;rdp;lifetime")
endif()

if(TARGET RdpClient AND TARGET TlsClient)
  waterwall_add_native_executable(rdp_client_hello_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rdp/rdp_client_hello_test.c
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/Internals/RdpTlsEngine/include
             ${CMAKE_SOURCE_DIR}/tunnels/Internals/TlsBufferBio/include
    DEFINITIONS RDP_TEST_CASE_DIR="${CMAKE_SOURCE_DIR}/tests/cases/rdp_roundtrip"
    LIBRARIES RdpClient RdpCommon TlsClient WaterWall::BoringSSL ww)
  add_waterwall_unit_test(waterwall.rdp_client_hello_unit rdp_client_hello_test "unit;tunnels;rdp;tls")
endif()
