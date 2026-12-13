if(TARGET ww)
  waterwall_add_native_executable(aes256gcm_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/crypto/aes256gcm_test.c)
  target_link_libraries(aes256gcm_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.aes256gcm_unit aes256gcm_test "unit;crypto;aes256gcm")

  waterwall_add_native_executable(crypto_primitives_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/crypto/crypto_primitives_test.c)
  target_link_libraries(crypto_primitives_test PRIVATE ww)
  target_include_directories(crypto_primitives_test PRIVATE ${CMAKE_BINARY_DIR}/ww/generated)
  add_waterwall_unit_test(waterwall.crypto_primitives_unit crypto_primitives_test "unit;crypto")

  waterwall_add_native_executable(wchecksum_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/crypto/wchecksum_test.c)
  target_link_libraries(wchecksum_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.wchecksum_unit wchecksum_test "unit;net;checksum")
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(global_crypto_startup_failure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/global_crypto_startup_failure_test.c
    ${CMAKE_SOURCE_DIR}/ww/instance/global_state.c)
  target_include_directories(global_crypto_startup_failure_test PRIVATE ${CMAKE_BINARY_DIR}/ww/generated)
  target_link_libraries(global_crypto_startup_failure_test PRIVATE ww)
  if(PROJECT_REQUIRES_OPENSSL AND WCRYPTO_BACKEND_SODIUM)
    target_sources(global_crypto_startup_failure_test PRIVATE
      ${CMAKE_SOURCE_DIR}/ww/crypto/global.c
    )
  else()
    target_link_options(global_crypto_startup_failure_test PRIVATE
      "-Wl,-u,wCryptoGlobalInit"
      "-Wl,--wrap=wCryptoGlobalInit"
    )
  endif()
  add_waterwall_unit_test(
    waterwall.global_crypto_startup_failure_unit
    global_crypto_startup_failure_test
    "unit;core;crypto;startup;failure"
  )

  if(PROJECT_REQUIRES_OPENSSL)
    waterwall_add_native_executable(openssl_partial_init_failure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/crypto/openssl_partial_init_failure_test.c)
    target_link_libraries(openssl_partial_init_failure_test PRIVATE ww)
    target_link_options(openssl_partial_init_failure_test PRIVATE
      "-Wl,--wrap=OPENSSL_init_ssl"
      "-Wl,--wrap=OPENSSL_cleanup"
    )
    add_waterwall_unit_test(
      waterwall.openssl_partial_init_failure_unit
      openssl_partial_init_failure_test
      "unit;core;crypto;openssl;startup;failure"
    )
  endif()
endif()
