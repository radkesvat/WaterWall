if(TARGET ww)
  waterwall_add_native_executable(tls_client_hello_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tls_client_hello_test.c)
  target_link_libraries(tls_client_hello_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.tls_client_hello_unit tls_client_hello_test "unit;net;tls")
endif()

foreach(tls_target IN ITEMS TlsClient TlsServer)
  if(TARGET ${tls_target})
    string(TOLOWER "${tls_target}" tls_name)
    set(bio_test "${tls_name}_buffer_bio_test")
    waterwall_add_native_executable(${bio_test} SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tls_buffer_bio_test.c)
    target_link_libraries(${bio_test} PRIVATE ${tls_target} ww)
    target_link_options(${bio_test} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    target_compile_definitions(${bio_test} PRIVATE
      TLS_BIO_TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.crt"
      TLS_BIO_TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.key")
    if(tls_target STREQUAL "TlsClient")
      target_include_directories(${bio_test} BEFORE PRIVATE
        ${CMAKE_SOURCE_DIR}/tunnels/TlsClient/boringssl/include)
      target_compile_definitions(${bio_test} PRIVATE BORINGSSL_PREFIX=WW_BSSL)
      target_link_libraries(${bio_test} PRIVATE ssl crypto)
      target_link_options(${bio_test} PRIVATE "-Wl,--wrap=WW_BSSL_EVP_AEAD_CTX_seal_scatter")
    endif()
    target_link_libraries(${bio_test} PRIVATE ww_test_support)
    add_waterwall_unit_test(waterwall.${tls_name}_buffer_bio_unit ${bio_test}
      "unit;tunnels;${tls_name};buffers;ownership")
  endif()
endforeach()

if(TARGET TlsServer)
  waterwall_add_native_executable(tlsserver_line_failure_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsserver_line_failure_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(tlsserver_line_failure_test TlsServer)
  target_link_options(tlsserver_line_failure_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=wtimerAddDeadline"
    "-Wl,--wrap=BIO_new"
    "-Wl,--wrap=BIO_free"
    "-Wl,--wrap=SSL_new"
  )
  target_link_libraries(tlsserver_line_failure_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.tlsserver_line_failure_unit
    tlsserver_line_failure_test
    "unit;tunnels;tlsserver;failure;line"
  )
endif()

if(LINUX AND TARGET TlsServer)
  waterwall_add_native_executable(tlsserver_sni_fallback_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsserver_sni_fallback_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(tlsserver_sni_fallback_test TlsServer)
  target_compile_definitions(tlsserver_sni_fallback_test PRIVATE
    TLSSERVER_TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.crt"
    TLSSERVER_TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.key"
  )
  target_link_options(tlsserver_sni_fallback_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=lineScheduleDelayedTask"
  )
  target_link_libraries(tlsserver_sni_fallback_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(waterwall.tlsserver_sni_fallback_unit tlsserver_sni_fallback_test
    "unit;tunnels;tlsserver;fallback;ownership")
endif()

if(LINUX AND TARGET TlsServer)
  waterwall_add_native_executable(tlsserver_fallback_finish_lifetime_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsserver_fallback_finish_lifetime_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(tlsserver_fallback_finish_lifetime_test TlsServer)
  target_link_options(tlsserver_fallback_finish_lifetime_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=lineScheduleDelayedTask"
  )
  target_link_libraries(tlsserver_fallback_finish_lifetime_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.tlsserver_fallback_finish_lifetime_unit
    tlsserver_fallback_finish_lifetime_test
    "unit;tunnels;tlsserver;fallback;finish;lifetime;reentrant;ownership;sanitizer"
  )
endif()

if(TARGET TlsClient)
  waterwall_add_native_executable(tlsclient_line_failure_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsclient_line_failure_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(tlsclient_line_failure_test TlsClient)
  target_include_directories(tlsclient_line_failure_test BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/TlsClient/boringssl/include
  )
  target_compile_definitions(tlsclient_line_failure_test PRIVATE BORINGSSL_PREFIX=WW_BSSL)
  target_link_options(tlsclient_line_failure_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=WW_BSSL_BIO_new"
    "-Wl,--wrap=WW_BSSL_BIO_free"
    "-Wl,--wrap=WW_BSSL_SSL_new"
    "-Wl,--wrap=WW_BSSL_SSL_add_application_settings"
  )
  target_link_libraries(tlsclient_line_failure_test PRIVATE StreamFragmenter ww ssl crypto ww_test_support)
  add_waterwall_unit_test(
    waterwall.tlsclient_line_failure_unit
    tlsclient_line_failure_test
    "unit;tunnels;tlsclient;failure;line"
  )
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
    waterwall_add_native_executable(tlsclient_fragment_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tlsclient_fragment_test.c)
    waterwall_line_failure_test_use_tunnel(tlsclient_fragment_test TlsClient)
    target_include_directories(tlsclient_fragment_test BEFORE PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/TlsClient/boringssl/include)
    target_link_options(tlsclient_fragment_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=nodemanagerGetConfigNodeByHash" "-Wl,--wrap=nodemanagerCreateTunnelInstance"
      "-Wl,--wrap=WW_BSSL_SSL_CTX_new" "-Wl,--wrap=WW_BSSL_BIO_new" "-Wl,--wrap=WW_BSSL_BIO_write"
      "-Wl,--wrap=WW_BSSL_X509_STORE_add_cert" "-Wl,--wrap=WW_BSSL_SSL_CTX_add_cert_compression_alg")
    target_link_libraries(tlsclient_fragment_test PRIVATE StreamFragmenter ww ssl crypto ww_test_support)
    add_waterwall_unit_test(waterwall.tlsclient_fragment_unit tlsclient_fragment_test
      "unit;tunnels;tlsclient;fragmenter;configuration;lifetime")
  endif()
endif()

if(LINUX AND TARGET TlsClient AND TARGET TlsServer)
  waterwall_add_native_executable(tls_stacked_acceptance_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/tls/tls_stacked_acceptance_test.c
      ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_compile_definitions(tls_stacked_acceptance_test PRIVATE
    TLSSERVER_TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.crt"
    TLSSERVER_TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.key")
  target_link_options(tls_stacked_acceptance_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(tls_stacked_acceptance_test PRIVATE TlsClient TlsServer ww)
  add_waterwall_unit_test(waterwall.tls_stacked_acceptance_unit tls_stacked_acceptance_test
    "unit;tunnels;tlsserver;tlsclient;handshake;dispatch")
endif()
