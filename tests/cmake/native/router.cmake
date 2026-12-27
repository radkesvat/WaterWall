set(ROUTER_GEOIP_TEST_DB "")
if(DEFINED maxminddb_SOURCE_DIR)
  set(ROUTER_GEOIP_TEST_DB "${maxminddb_SOURCE_DIR}/t/maxmind-db/test-data/GeoLite2-Country-Test.mmdb")
elseif(DEFINED CPM_PACKAGE_maxminddb_SOURCE_DIR)
  set(ROUTER_GEOIP_TEST_DB "${CPM_PACKAGE_maxminddb_SOURCE_DIR}/t/maxmind-db/test-data/GeoLite2-Country-Test.mmdb")
endif()

if(TARGET Router AND EXISTS "${ROUTER_GEOIP_TEST_DB}")
  waterwall_add_native_executable(router_geoip_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/router_geoip_test.c)
  target_include_directories(router_geoip_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include
    ${CMAKE_SOURCE_DIR}/tunnels/Router
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include/Router
  )
  target_compile_definitions(router_geoip_test PRIVATE
    ROUTER_GEOIP_TEST_DB="${ROUTER_GEOIP_TEST_DB}"
  )
  target_link_libraries(router_geoip_test PRIVATE Router ww)
  add_waterwall_unit_test(waterwall.router_geoip_unit router_geoip_test "unit;tunnels;router;geoip")
endif()

if(TARGET Router)
  add_test(
    NAME waterwall.router_geosite_generator_unit
    COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_SOURCE_DIR}/tests/router_geosite_generator_test.py"
  )
  set_tests_properties(waterwall.router_geosite_generator_unit PROPERTIES
    TIMEOUT 30
    LABELS "unit;tunnels;router;geosite"
  )

  waterwall_add_native_executable(router_geosite_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/router_geosite_test.c)
  target_include_directories(router_geosite_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include
    ${CMAKE_SOURCE_DIR}/tunnels/Router
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include/Router
  )
  target_link_libraries(router_geosite_test PRIVATE Router ww)
  add_waterwall_unit_test(waterwall.router_geosite_unit router_geosite_test "unit;tunnels;router;geosite")

  waterwall_add_native_executable(router_sniffing_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/router_sniffing_test.c)
  target_include_directories(router_sniffing_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include
    ${CMAKE_SOURCE_DIR}/tunnels/Router
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include/Router
  )
  target_compile_definitions(router_sniffing_test PRIVATE
    ROUTER_QUIC_SNI_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/router_quic_sni/vectors"
  )
  target_link_libraries(router_sniffing_test PRIVATE Router ww)
  add_waterwall_unit_test(waterwall.router_sniffing_unit router_sniffing_test "unit;tunnels;router;sniffing")
endif()

if(TARGET SniffRouter)
  waterwall_add_native_executable(sniffrouter_classifier_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/sniffrouter_classifier_test.c)
  target_include_directories(sniffrouter_classifier_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/SniffRouter/include
    ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include
  )
  target_link_libraries(sniffrouter_classifier_test PRIVATE SniffRouter ReverseClient ww)
  add_waterwall_unit_test(waterwall.sniffrouter_classifier_unit sniffrouter_classifier_test "unit;tunnels;sniffrouter")
endif()

if(TARGET SniffRouter AND TARGET Router)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    waterwall_add_native_executable(router_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/router_splice_test.c)
    target_include_directories(router_splice_test PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/Router
      ${CMAKE_SOURCE_DIR}/tunnels/ReverseClient/include
    )
    target_compile_definitions(router_splice_test PRIVATE
      ROUTER_QUIC_SNI_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/router_quic_sni/vectors"
    )
    target_link_libraries(router_splice_test PRIVATE SniffRouter Router ww)
    target_link_options(router_splice_test PRIVATE "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer"
                        "-Wl,--wrap=wtimerAddDeadline")
    add_waterwall_unit_test(
      waterwall.router_splice_unit
      router_splice_test
      "unit;tunnels;router;sniffrouter;splice;lifetime"
    )
  endif()

  waterwall_add_native_executable(router_chain_ownership_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/router_chain_ownership_test.c)
  target_include_directories(router_chain_ownership_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/SniffRouter/include
    ${CMAKE_SOURCE_DIR}/tunnels/Router/include
    ${CMAKE_SOURCE_DIR}/tunnels/Router
  )
  target_link_libraries(router_chain_ownership_test PRIVATE SniffRouter Router ReverseClient ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(router_chain_ownership_test PRIVATE WW_ROUTER_LOOKUP_WRAP_TEST=1)
    target_link_options(router_chain_ownership_test PRIVATE "-Wl,--wrap=nodemanagerGetConfigNodeByHash")
  endif()
  add_waterwall_unit_test(
    waterwall.router_chain_ownership_unit
    router_chain_ownership_test
    "unit;tunnels;router;sniffrouter;chain;ownership"
  )
endif()

if(TARGET Router)
  waterwall_add_native_executable(router_evaluation_failure_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/router/router_evaluation_failure_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(router_evaluation_failure_test Router)
  # Per-source properties are directory scoped, so Router's own relaxation for the STC regex implementation unit
  # has to be repeated where the source is compiled.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set_source_files_properties(${CMAKE_SOURCE_DIR}/tunnels/Router/common/stc_regex.c
      PROPERTIES COMPILE_OPTIONS "-Wno-nested-externs")
  endif()
  target_link_options(router_evaluation_failure_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=MMDB_lookup_sockaddr"
    "-Wl,--wrap=MMDB_get_value"
    # cregex_match_sv() is a macro; cregex_match_opt() is the symbol it actually links against.
    "-Wl,--wrap=cregex_match_opt"
  )
  target_link_libraries(router_evaluation_failure_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.router_evaluation_failure_unit
    router_evaluation_failure_test
    "unit;tunnels;router;failure;line"
  )
endif()
